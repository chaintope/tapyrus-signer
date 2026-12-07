// Copyright (c) 2019 Chaintope Inc.

use crate::errors;
use crate::serialize::{ByteBufVisitor, HexStrVisitor};
use redis::{Client, Commands, ControlFlow, PubSubCommands, RedisError, RedisResult};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::any::Any;
use std::cmp::Ordering;
use std::fmt::{Debug, Display};
use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{channel, Receiver, Sender};
/// メッセージを受け取って、それを処理するためのモジュール
/// メッセージの処理は、メッセージの種類とラウンドの状態に依存する。
/// ラウンドの状態は 誰が master であるか（自身がmaster であるか）。ラウンドが実行中であるか、開始待ちであるか。などで変わる
use std::sync::Arc;
use std::thread;
use std::thread::JoinHandle;
use std::time::Duration;
use tapyrus::PublicKey;

use curv::cryptographic_primitives::secret_sharing::feldman_vss::VerifiableSS;
use curv::FE;
use serde::export::fmt::Error;
use serde::export::Formatter;
use std::collections::HashSet;
use std::sync::mpsc::TryRecvError;
use tapyrus::blockdata::block::Block;
use tapyrus::hash_types::BlockSigHash;

/// Signer identifier is his public key.
#[derive(Eq, Hash, Copy, Clone)]
pub struct SignerID {
    pub pubkey: PublicKey,
}

impl Debug for SignerID {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), Error> {
        write!(f, "SignerID({})", self.pubkey)
    }
}

impl SignerID {
    pub fn new(pubkey: PublicKey) -> Self {
        SignerID { pubkey }
    }
}

impl std::fmt::Display for SignerID {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.pubkey)
    }
}

impl PartialEq for SignerID {
    fn eq(&self, other: &Self) -> bool {
        self.pubkey.to_bytes().eq(&other.pubkey.to_bytes())
    }
}

impl PartialOrd for SignerID {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let a = self.pubkey.key.serialize();
        let b = other.pubkey.key.serialize();
        PartialOrd::partial_cmp(&a[..], &b[..])
    }
}

impl Ord for SignerID {
    fn cmp(&self, other: &Self) -> Ordering {
        let a = self.pubkey.key.serialize();
        let b = other.pubkey.key.serialize();
        Ord::cmp(&a[..], &b[..])
    }
}

impl Serialize for SignerID {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let hex = hex::encode(&self.pubkey.key.serialize()[..]);
        serializer.serialize_str(&hex)
    }
}

impl<'de> Deserialize<'de> for SignerID {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = deserializer.deserialize_str(HexStrVisitor::new())?;
        let pubkey = PublicKey::from_slice(&vec).map_err(de::Error::custom)?;
        let signer_id = SignerID::new(pubkey);
        Ok(signer_id)
    }
}

/// Messages which are sent to and received from other signer nodes
#[derive(PartialEq, Debug, Serialize, Deserialize)]
pub enum MessageType {
    Candidateblock(Block),
    Completedblock(Block),
    Blockvss(BlockSigHash, VerifiableSS, FE, VerifiableSS, FE),
    Blockparticipants(BlockSigHash, HashSet<SignerID>),
    Blocksig(BlockSigHash, FE, FE),
}

impl Display for MessageType {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result<(), Error> {
        match self {
            MessageType::Candidateblock(_) => write!(f, "Candidateblock"),
            MessageType::Completedblock(_) => write!(f, "Completedblock"),
            MessageType::Blockvss(_, _, _, _, _) => write!(f, "Blockvss"),
            MessageType::Blockparticipants(_, _) => write!(f, "Blockparticipants"),
            MessageType::Blocksig(_, _, _) => write!(f, "Blocksig"),
        }
    }
}

#[derive(PartialEq, Debug, Serialize, Deserialize)]
pub struct Message {
    pub message_type: MessageType,
    pub sender_id: SignerID,
    pub receiver_id: Option<SignerID>,
}

#[derive(Debug, PartialEq)]
pub struct Signature(pub secp256k1::Signature);

impl Serialize for Signature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let ser = self.0.serialize_der();
        serializer.serialize_bytes(&ser[..])
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = deserializer.deserialize_byte_buf(ByteBufVisitor)?;
        let signature = secp256k1::Signature::from_der(&vec).map_err(de::Error::custom)?;
        Ok(Signature(signature))
    }
}

pub trait ConnectionManager {
    type ERROR: std::error::Error;
    fn broadcast_message(&self, message: Message);
    fn send_message(&self, message: Message);
    fn start(
        &self,
        message_processor: impl FnMut(Message) -> ControlFlow<()> + Send + 'static,
        id: SignerID,
    ) -> JoinHandle<()>;
    fn test_connection(&self) -> Result<(), errors::Error>;
    fn take_error(
        &mut self,
    ) -> Result<ConnectionManagerError<Self::ERROR>, std::sync::mpsc::TryRecvError>;
}

#[derive(Debug)]
pub struct ConnectionManagerError<E: std::error::Error> {
    description: String,
    cause: Option<E>,
}

impl<E: std::error::Error> std::fmt::Display for ConnectionManagerError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl<E: std::error::Error> std::error::Error for ConnectionManagerError<E> {
    fn description(&self) -> &str {
        &self.description
    }

    fn cause(&self) -> Option<&dyn std::error::Error> {
        match self.cause {
            Some(ref e) => Some(e),
            None => None,
        }
    }
}

impl From<RedisError> for ConnectionManagerError<RedisError> {
    fn from(cause: RedisError) -> ConnectionManagerError<RedisError> {
        ConnectionManagerError {
            description: format!("{:?}", cause),
            cause: Some(cause),
        }
    }
}

pub struct RedisManager {
    pub client: Arc<Client>,
    error_sender: Sender<ConnectionManagerError<RedisError>>,
    pub error_receiver: Receiver<ConnectionManagerError<RedisError>>,
}

impl RedisManager {
    pub fn new(host: String, port: String) -> Self {
        let url: &str = &format!("redis://{}:{}", host, port);
        let client = Arc::new(Client::open(url).unwrap());
        let (s, r): (
            Sender<ConnectionManagerError<RedisError>>,
            Receiver<ConnectionManagerError<RedisError>>,
        ) = channel();
        RedisManager {
            client,
            error_sender: s,
            error_receiver: r,
        }
    }

    fn subscribe<F>(&self, message_processor: F, id: SignerID) -> thread::JoinHandle<()>
    where
        F: FnMut(Message) -> ControlFlow<()> + Send + 'static,
    {
        let client = Arc::clone(&self.client);
        let error_sender = self.error_sender.clone();
        let channel_name = format!("tapyrus-signer-{}", id.pubkey.key);
        thread::Builder::new()
            .name("RedisManagerThread".to_string())
            .spawn(move || {
                fn inner_subscribe<F2>(
                    id: SignerID,
                    client: Arc<Client>,
                    mut message_processor: F2,
                    channel_name: &str,
                ) -> Result<(), ConnectionManagerError<RedisError>>
                where
                    F2: FnMut(Message) -> ControlFlow<()> + Send + 'static,
                {
                    let mut conn = client.get_connection()?;
                    conn.subscribe(&["tapyrus-signer", channel_name], |msg| {
                        let message = match RedisManager::decode_message(msg.get_payload()) {
                            Some(message) => message,
                            None => return ControlFlow::Continue,
                        };
                        if id == message.sender_id {
                            // Ignore the message when the sender is myself.
                            ControlFlow::Continue
                        } else {
                            message_processor(message)
                        }
                    })?;
                    Ok(())
                }
                // A panic here would end the thread without a word, and the signer would
                // stop receiving messages. Report it, so the signer node subscribes again.
                let result = panic::catch_unwind(AssertUnwindSafe(|| {
                    inner_subscribe(id, client, message_processor, &channel_name)
                }));
                let error = match result {
                    Ok(Ok(())) => return,
                    Ok(Err(e)) => e,
                    Err(payload) => ConnectionManagerError {
                        description: format!(
                            "RedisManagerThread panicked: {}",
                            panic_message(payload.as_ref())
                        ),
                        cause: None,
                    },
                };
                let _ = error_sender.send(error);
            })
            .expect("Failed create RedisManagerThread.")
    }

    /// The signer message in a payload received from Redis. A payload that
    /// cannot be read or is not a valid message is logged and skipped, so the
    /// signer goes on with its round.
    fn decode_message(payload: RedisResult<String>) -> Option<Message> {
        let payload = match payload {
            Ok(payload) => payload,
            Err(e) => {
                log::error!(
                    "Skipped a Redis message whose payload cannot be read: {}",
                    e
                );
                return None;
            }
        };
        log::trace!("receive message. payload: {}", payload);
        // curv's deserializers panic instead of returning an error on a malformed
        // scalar or point, so a panic is caught and skipped like any other error.
        match panic::catch_unwind(|| serde_json::from_str::<Message>(&payload)) {
            Ok(Ok(message)) => Some(message),
            Ok(Err(e)) => {
                log::error!(
                    "Skipped a Redis message that is not a valid signer message: {}",
                    e
                );
                None
            }
            Err(payload) => {
                log::error!(
                    "Skipped a Redis message that is not a valid signer message: {}",
                    panic_message(payload.as_ref())
                );
                None
            }
        }
    }

    fn process_message(&self, message: Message, to: String) {
        let client = Arc::clone(&self.client);
        let error_sender = self.error_sender.clone();
        let message_in_thread = serde_json::to_string(&message).unwrap();

        let thread = thread::Builder::new()
            .name("RedisBroadcastThread".to_string())
            .spawn(move || {
                fn inner_process_message(
                    client: Arc<Client>,
                    message: &str,
                    to: &str,
                ) -> Result<(), ConnectionManagerError<RedisError>> {
                    let mut conn = client.get_connection()?;
                    thread::sleep(Duration::from_millis(500));

                    conn.set_write_timeout(Some(Duration::from_secs(5)))?;
                    log::trace!("Publish {} to tapyrus-signer channel.", message);

                    let _: () = conn.publish(to, message)?;
                    Ok(())
                }
                match inner_process_message(client, &message_in_thread, &to) {
                    Ok(()) => log::trace!(
                        "Success to send message {} in channel {}",
                        message_in_thread,
                        to
                    ),
                    Err(e) => {
                        let _ = error_sender.send(e);
                    }
                };
            })
            .unwrap();
        if let Err(e) = thread.join() {
            log::error!("Can't connect to Redis Server: {:?}", e);
        }
    }

    fn clear_error(&self) {
        loop {
            match self.error_receiver.try_recv() {
                Ok(e) => log::warn!("Exhaust error {:?}", e),
                Err(TryRecvError::Empty) => break,
                Err(_) => break,
            }
        }
    }
}

/// The message a panic was raised with, from its payload.
fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&str>() {
        message.to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "unknown panic".to_string()
    }
}

impl ConnectionManager for RedisManager {
    type ERROR = RedisError;

    fn broadcast_message(&self, message: Message) {
        assert!(message.receiver_id.is_none());
        let channel_name = "tapyrus-signer".to_string();
        log::debug!(
            "broadcast_message channel_name: {}, message: {:?}",
            channel_name,
            message
        );
        self.process_message(message, channel_name);
    }

    fn send_message(&self, message: Message) {
        assert!(message.receiver_id.is_some());
        let channel_name = format!("tapyrus-signer-{}", message.receiver_id.unwrap().pubkey.key);
        log::debug!(
            "send_message channel_name: {}, message: {:?}",
            channel_name,
            message
        );
        self.process_message(message, channel_name);
    }

    fn start(
        &self,
        message_processor: impl FnMut(Message) -> ControlFlow<()> + Send + 'static,
        id: SignerID,
    ) -> JoinHandle<()> {
        self.clear_error();
        self.subscribe(message_processor, id)
    }

    fn test_connection(&self) -> Result<(), errors::Error> {
        match self.client.get_connection() {
            Ok(_) => Ok(()),
            Err(e) => Err(errors::Error::from(e)),
        }
    }

    fn take_error(
        &mut self,
    ) -> Result<ConnectionManagerError<Self::ERROR>, std::sync::mpsc::TryRecvError> {
        self.error_receiver.try_recv()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::tests::helper::blocks::get_block;
    use crate::tests::helper::keys::TEST_KEYS;
    use curv::elliptic::curves::traits::ECScalar;
    use std::collections::BTreeMap;
    use std::str::FromStr;

    #[test]
    #[should_panic(expected = "ConnectionManagerError")]
    fn test_error_when_sending_message_without_redis_connection() {
        // create un-usable connection
        let mut connection_manager = RedisManager::new("0.0.0.0".to_string(), "999".to_string());
        let sender_id = SignerID {
            pubkey: TEST_KEYS.pubkeys()[4],
        };

        let block = get_block(0);

        let message = Message {
            message_type: MessageType::Candidateblock(block),
            sender_id,
            receiver_id: None,
        };

        connection_manager.process_message(message, "channel".to_string());

        match connection_manager.take_error() {
            Ok(e) => {
                panic!("{}", e.to_string());
            }
            Err(_e) => {}
        }
    }

    #[test]
    #[ignore]
    fn redis_connection_test() {
        let connection_manager = Arc::new(RedisManager::new(
            "localhost".to_string(),
            "6379".to_string(),
        ));
        let sender_id = SignerID {
            pubkey: TEST_KEYS.pubkeys()[4],
        };

        let message_processor = move |message: Message| {
            let block = get_block(0);
            assert_eq!(message.message_type, MessageType::Candidateblock(block));
            ControlFlow::Break(())
        };

        let subscriber = connection_manager.subscribe(message_processor, sender_id);

        let block = get_block(0);
        let message = Message {
            message_type: MessageType::Candidateblock(block),
            sender_id,
            receiver_id: None,
        };
        connection_manager.broadcast_message(message);

        subscriber.join().unwrap();
    }

    #[test]
    fn signer_id_serialize_test() {
        let pubkey = TEST_KEYS.pubkeys()[4];
        let signer_id: SignerID = SignerID { pubkey };
        let serialized = serde_json::to_string(&signer_id).unwrap();
        assert_eq!(
            "\"03831a69b8009833ab5b0326012eaf489bfea35a7321b1ca15b11d88131423fafc\"",
            serialized
        );
    }

    #[test]
    fn signer_id_deserialize_test() {
        let serialized = "\"03831a69b8009833ab5b0326012eaf489bfea35a7321b1ca15b11d88131423fafc\"";
        let signer_id = serde_json::from_str::<SignerID>(serialized).unwrap();

        let pubkey = TEST_KEYS.pubkeys()[4];
        let expected: SignerID = SignerID { pubkey };
        assert_eq!(expected, signer_id);
    }

    #[test]
    fn signer_id_deserialize_invalid_key_test() {
        // Valid hex, but not a public key: an error, not a panic.
        let serialized = "\"0400\"";
        assert!(serde_json::from_str::<SignerID>(serialized).is_err());
    }

    #[test]
    fn signature_deserialize_invalid_der_test() {
        assert!(serde_json::from_str::<Signature>("[1, 2, 3]").is_err());
    }

    #[test]
    fn decode_message_test() {
        let message = Message {
            message_type: MessageType::Candidateblock(get_block(0)),
            sender_id: SignerID::new(TEST_KEYS.pubkeys()[4]),
            receiver_id: None,
        };
        let payload = serde_json::to_string(&message).unwrap();
        assert_eq!(
            RedisManager::decode_message(Ok(payload.clone())),
            Some(message)
        );

        // Skipped, not panicking: an unreadable payload, a payload that is not
        // a message, and a message whose sender is not a public key.
        let unreadable: RedisResult<String> = Err(RedisError::from((
            redis::ErrorKind::TypeError,
            "not a string",
        )));
        assert_eq!(RedisManager::decode_message(unreadable), None);
        assert_eq!(
            RedisManager::decode_message(Ok("not json".to_string())),
            None
        );
        let sender_hex = serde_json::to_string(&SignerID::new(TEST_KEYS.pubkeys()[4])).unwrap();
        let bad_sender = payload.replace(&sender_hex, "\"0400\"");
        assert_ne!(bad_sender, payload);
        assert_eq!(RedisManager::decode_message(Ok(bad_sender)), None);
    }

    #[test]
    fn decode_message_malformed_share_test() {
        // curv panics on these while deserializing; they are skipped, not panicking.
        let threshold: usize = 1;
        let share_count: usize = 3;
        let secret: FE = ECScalar::new_random();
        let (vss, shares) = VerifiableSS::share(threshold, share_count, &secret);
        let message = Message {
            message_type: MessageType::Blockvss(
                BlockSigHash::default(),
                vss.clone(),
                shares[0].clone(),
                vss.clone(),
                shares[1].clone(),
            ),
            sender_id: SignerID::new(TEST_KEYS.pubkeys()[4]),
            receiver_id: None,
        };
        let payload = serde_json::to_string(&message).unwrap();
        assert_eq!(
            RedisManager::decode_message(Ok(payload.clone())),
            Some(message)
        );

        let point = serde_json::to_string(&vss.commitments[0]).unwrap();
        let share = serde_json::to_string(&shares[0]).unwrap();
        for (from, to) in vec![
            (point.as_str(), "{\"x\":\"zz\",\"y\":\"zz\"}"),
            (point.as_str(), "{\"x\":\"1\",\"y\":\"1\"}"),
            (point.as_str(), "{\"z\":\"1\"}"),
            (share.as_str(), "\"zz\""),
        ] {
            let malformed = payload.replacen(from, to, 1);
            assert_ne!(malformed, payload);
            assert_eq!(RedisManager::decode_message(Ok(malformed)), None);
        }
    }

    #[test]
    fn test_sort_signer_id() {
        let alice = SignerID::new(
            PublicKey::from_str(
                "03831a69b8009833ab5b0326012eaf489bfea35a7321b1ca15b11d88131423fafc",
            )
            .unwrap(),
        );
        let bob = SignerID::new(
            PublicKey::from_str(
                "02ce7edc292d7b747fab2f23584bbafaffde5c8ff17cf689969614441e0527b900",
            )
            .unwrap(),
        );
        let carol = SignerID::new(
            PublicKey::from_str(
                "0461cc17fc4755599a903c59b2f2b886824afc1dd746632bb053ca2f4297f4b10fc02b133f1644f0fd64a74a7a6b35f78bf5d3354c0be5bb66d16d8fc499fa2a82",
            )
            .unwrap(),
        );

        assert!(alice > bob);
        assert!(bob > carol);

        //Sort key in BTreeMap.
        let mut map: BTreeMap<SignerID, &str> = BTreeMap::new();
        map.insert(alice, "a");
        map.insert(bob, "b");
        map.insert(carol, "c");
        let values: Vec<&str> = map.values().cloned().collect();
        assert_eq!(values, vec!["c", "b", "a"]);
    }
}
