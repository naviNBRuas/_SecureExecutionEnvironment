//! Inter-process communication broker
//! Provides secure and efficient IPC mechanisms

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::sync::RwLock;
use std::time::Duration;
use tokio::time::timeout;

/// Error types for IPC operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    ConnectionFailed,
    MessageSendFailed,
    MessageReceiveFailed,
    Timeout,
    InvalidChannel,
    SerializationFailed,
    ChannelClosed,
    Unauthorized,
    InternalError,
    RateLimitExceeded,
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IpcError::ConnectionFailed => write!(f, "Connection failed"),
            IpcError::MessageSendFailed => write!(f, "Message send failed"),
            IpcError::MessageReceiveFailed => write!(f, "Message receive failed"),
            IpcError::Timeout => write!(f, "Operation timed out"),
            IpcError::InvalidChannel => write!(f, "Invalid channel specified"),
            IpcError::SerializationFailed => write!(f, "Serialization failed"),
            IpcError::ChannelClosed => write!(f, "Channel is closed"),
            IpcError::Unauthorized => write!(f, "Unauthorized access"),
            IpcError::InternalError => write!(f, "Internal error occurred"),
            IpcError::RateLimitExceeded => write!(f, "Rate limit exceeded"),
        }
    }
}

impl std::error::Error for IpcError {}

/// Message types for IPC
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MessageType {
    Request,
    Response,
    Notification,
    Error,
}

/// IPC message structure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcMessage {
    pub id: String,
    pub msg_type: MessageType,
    pub source: String,
    pub destination: String,
    pub payload: serde_json::Value,
    pub timestamp: u64,
    pub correlation_id: Option<String>,
}

impl IpcMessage {
    /// Create a new request message
    pub fn new_request(source: &str, dest: &str, payload: serde_json::Value) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            msg_type: MessageType::Request,
            source: source.to_string(),
            destination: dest.to_string(),
            payload,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            correlation_id: None,
        }
    }

    /// Create a new response message
    pub fn new_response(request_id: &str, payload: serde_json::Value) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            msg_type: MessageType::Response,
            source: "system".to_string(), // Will be overridden by broker or sender
            destination: "system".to_string(), // Will be set by broker or sender
            payload,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            correlation_id: Some(request_id.to_string()),
        }
    }

    /// Create a new notification message
    pub fn new_notification(source: &str, dest: &str, payload: serde_json::Value) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            msg_type: MessageType::Notification,
            source: source.to_string(),
            destination: dest.to_string(),
            payload,
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            correlation_id: None,
        }
    }
}

/// Channel security levels
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    Public,
    Protected,
    Private,
}

/// Channel configuration
#[derive(Debug, Clone)]
pub struct ChannelConfig {
    pub security_level: SecurityLevel,
    pub max_message_size: usize,
    pub rate_limit: Option<u32>, // Messages per second
    pub allowed_senders: Option<Vec<String>>,
    pub allowed_receivers: Option<Vec<String>>,
    pub ttl: Option<Duration>,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            security_level: SecurityLevel::Public,
            max_message_size: 1024 * 1024, // 1MB
            rate_limit: None,
            allowed_senders: None,
            allowed_receivers: None,
            ttl: None,
        }
    }
}

/// Client connection handle
pub struct ClientHandle {
    sender: mpsc::UnboundedSender<IpcMessage>,
    receiver: mpsc::UnboundedReceiver<IpcMessage>,
}

impl ClientHandle {
    /// Send a message through the client handle
    /// Note: This queues the message to the client's own receiver. 
    /// To send to the broker/other clients, use `broker.publish` or `broker.send_direct`.
    /// In a typical local usage, the client interacts with the broker directly.
    pub async fn send_message(&mut self, message: IpcMessage) -> Result<(), IpcError> {
        self.sender.send(message).map_err(|_| IpcError::MessageSendFailed)
    }

    /// Receive a message through the client handle
    pub async fn receive_message(&mut self) -> Result<IpcMessage, IpcError> {
        self.receiver.recv().await.ok_or(IpcError::MessageReceiveFailed)
    }
}

/// IPC Broker structure
pub struct IpcBroker {
    clients: Arc<RwLock<HashMap<String, mpsc::UnboundedSender<IpcMessage>>>>,
    channel_configs: Arc<RwLock<HashMap<String, ChannelConfig>>>,
    subscriptions: Arc<RwLock<HashMap<String, HashSet<String>>>>,
    // (channel, sender) -> (messages seen in the current window, window start)
    rate_windows: Arc<RwLock<HashMap<(String, String), (u32, std::time::Instant)>>>,
    security_enabled: bool,
}

impl IpcBroker {
    /// Create a new IPC broker
    pub fn new(security_enabled: bool) -> Self {
        Self {
            clients: Arc::new(RwLock::new(HashMap::new())),
            channel_configs: Arc::new(RwLock::new(HashMap::new())),
            subscriptions: Arc::new(RwLock::new(HashMap::new())),
            rate_windows: Arc::new(RwLock::new(HashMap::new())),
            security_enabled,
        }
    }

    /// Enforce a channel's `rate_limit` (messages/second) for a given sender.
    /// Uses a simple fixed 1-second window per (channel, sender) pair.
    async fn check_rate_limit(&self, channel_name: &str, sender: &str, limit: u32) -> Result<(), IpcError> {
        let key = (channel_name.to_string(), sender.to_string());
        let mut windows = self.rate_windows.write().await;
        let now = std::time::Instant::now();

        let entry = windows.entry(key).or_insert((0, now));
        if now.duration_since(entry.1) >= Duration::from_secs(1) {
            entry.0 = 0;
            entry.1 = now;
        }

        if entry.0 >= limit {
            return Err(IpcError::RateLimitExceeded);
        }

        entry.0 += 1;
        Ok(())
    }

    /// Register a new client with the broker
    pub async fn register_client(&self, client_id: &str) -> Result<ClientHandle, IpcError> {
        let (sender, receiver) = mpsc::unbounded_channel();
        
        let mut clients = self.clients.write().await;
        clients.insert(client_id.to_string(), sender.clone());
        drop(clients);

        Ok(ClientHandle {
            sender,
            receiver,
        })
    }

    /// Unregister a client from the broker
    pub async fn unregister_client(&self, client_id: &str) -> Result<(), IpcError> {
        let mut clients = self.clients.write().await;
        clients.remove(client_id);
        
        // Also remove from all subscriptions
        let mut subscriptions = self.subscriptions.write().await;
        for subscribers in subscriptions.values_mut() {
            subscribers.remove(client_id);
        }
        
        Ok(())
    }

    /// Create a new communication channel
    pub async fn create_channel(&self, channel_name: &str, config: ChannelConfig) -> Result<(), IpcError> {
        let mut configs = self.channel_configs.write().await;
        configs.insert(channel_name.to_string(), config);
        
        // Ensure subscription set exists
        let mut subs = self.subscriptions.write().await;
        subs.entry(channel_name.to_string()).or_insert_with(HashSet::new);
        
        Ok(())
    }

    /// Destroy a channel
    pub async fn destroy_channel(&self, channel_name: &str) -> Result<(), IpcError> {
        let mut configs = self.channel_configs.write().await;
        configs.remove(channel_name);
        
        let mut subs = self.subscriptions.write().await;
        subs.remove(channel_name);
        
        Ok(())
    }

    /// Subscribe a client to a channel
    pub async fn subscribe(&self, client_id: &str, channel_name: &str) -> Result<(), IpcError> {
        // Verify channel exists
        let configs = self.channel_configs.read().await;
        if !configs.contains_key(channel_name) {
            return Err(IpcError::InvalidChannel);
        }
        drop(configs);
        
        // Verify client exists
        let clients = self.clients.read().await;
        if !clients.contains_key(client_id) {
            return Err(IpcError::ConnectionFailed); // Client not found
        }
        drop(clients);
        
        let mut subs = self.subscriptions.write().await;
        subs.entry(channel_name.to_string())
            .or_insert_with(HashSet::new)
            .insert(client_id.to_string());
        
        Ok(())
    }

    /// Unsubscribe a client from a channel
    pub async fn unsubscribe(&self, client_id: &str, channel_name: &str) -> Result<(), IpcError> {
        let mut subs = self.subscriptions.write().await;
        if let Some(subscribers) = subs.get_mut(channel_name) {
            subscribers.remove(client_id);
            Ok(())
        } else {
            Err(IpcError::InvalidChannel)
        }
    }

    /// Publish a message to a channel
    pub async fn publish(&self, channel_name: &str, message: IpcMessage) -> Result<(), IpcError> {
        // Look up the channel config once; needed for security, size, and rate-limit checks below.
        let rate_limit = {
            let configs = self.channel_configs.read().await;
            let config = configs.get(channel_name).ok_or(IpcError::InvalidChannel)?;

            if self.security_enabled {
                // Check authorization
                match config.security_level {
                    SecurityLevel::Public => {},
                    SecurityLevel::Protected => {
                        // In a real implementation, check if source is authorized
                        // For now, allow all
                    },
                    SecurityLevel::Private => {
                        // Check if source is specifically allowed
                        if let Some(ref allowed_senders) = config.allowed_senders {
                            if !allowed_senders.contains(&message.source) {
                                return Err(IpcError::Unauthorized);
                            }
                        }
                    },
                }

                // Check message size
                let msg_size = serde_json::to_string(&message)
                    .map_err(|_| IpcError::SerializationFailed)?
                    .len();

                if msg_size > config.max_message_size {
                    return Err(IpcError::MessageSendFailed);
                }
            }

            config.rate_limit
        };

        if let Some(limit) = rate_limit {
            self.check_rate_limit(channel_name, &message.source, limit).await?;
        }

        // Route to subscribers
        let subs = self.subscriptions.read().await;
        let clients = self.clients.read().await;
        
        if let Some(subscribers) = subs.get(channel_name) {
            for client_id in subscribers {
                if let Some(sender) = clients.get(client_id) {
                    // Ignore errors for individual clients in broadcast
                    // We clone the message for each client
                    let _ = sender.send(message.clone());
                }
            }
        }
        
        Ok(())
    }

    /// Send a direct message to a client
    pub async fn send_direct(&self, client_id: &str, message: IpcMessage) -> Result<(), IpcError> {
        let clients = self.clients.read().await;
        let client_sender = clients.get(client_id).ok_or(IpcError::InvalidChannel)?; // "InvalidChannel" used as "Invalid Destination" here
        
        client_sender.send(message).map_err(|_| IpcError::MessageSendFailed)
    }

    /// Broadcast a message to all connected clients
    pub async fn broadcast(&self, message: IpcMessage) -> Result<(), IpcError> {
        let clients = self.clients.read().await;
        
        for (_, sender) in clients.iter() {
            let _ = sender.send(message.clone());
        }
        
        Ok(())
    }

    /// Send a request and wait for a response (request-response pattern)
    pub async fn request_response(
        &self,
        channel_name: &str,
        request: IpcMessage,
        timeout_duration: Duration,
    ) -> Result<IpcMessage, IpcError> {
        let correlation_id = request.id.clone();
        let mut client_handle = self.register_client(&correlation_id).await?;
        
        // Modify request source to be the temporary client ID so the receiver knows where to reply
        let mut request = request;
        request.source = correlation_id.clone();
        
        // Publish the request
        self.publish(channel_name, request).await?;
        
        // Wait for response with timeout
        let response = timeout(timeout_duration, async {
            client_handle.receive_message().await
        }).await.map_err(|_| IpcError::Timeout)?;
        
        self.unregister_client(&correlation_id).await?;
        
        response
    }

    /// Get statistics about the broker
    pub async fn get_stats(&self) -> BrokerStats {
        let channels_count = self.channel_configs.read().await.len();
        let clients_count = self.clients.read().await.len();
        
        BrokerStats {
            channels_count,
            clients_count,
            security_enabled: self.security_enabled,
        }
    }
}

/// Statistics about the broker
#[derive(Debug, Clone)]
pub struct BrokerStats {
    pub channels_count: usize,
    pub clients_count: usize,
    pub security_enabled: bool,
}

/// Convenience function to create a new broker
pub fn create_broker(security_enabled: bool) -> IpcBroker {
    IpcBroker::new(security_enabled)
}

/// Get the version of the IPC broker
pub fn version() -> &'static str {
    "1.0.0"
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio;

    #[tokio::test]
    async fn test_broker_creation() {
        let broker = IpcBroker::new(true);
        let stats = broker.get_stats().await;
        assert_eq!(stats.channels_count, 0);
        assert_eq!(stats.clients_count, 0);
        assert_eq!(stats.security_enabled, true);
    }

    #[tokio::test]
    async fn test_client_registration() {
        let broker = IpcBroker::new(false);
        let result = broker.register_client("test_client").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_channel_creation() {
        let broker = IpcBroker::new(false);
        let config = ChannelConfig::default();
        let result = broker.create_channel("test_channel", config).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_message_publish_subscribe() {
        let broker = IpcBroker::new(false);
        
        // Create a channel
        let config = ChannelConfig::default();
        broker.create_channel("test_channel", config).await.unwrap();
        
        // Register client
        let mut client = broker.register_client("subscriber").await.unwrap();
        broker.subscribe("subscriber", "test_channel").await.unwrap();
        
        // Register another client (should not receive)
        let mut client_ignore = broker.register_client("ignore").await.unwrap();
        
        // Publish
        let payload = serde_json::json!({"data": "test"});
        let message = IpcMessage::new_request("publisher", "test_channel", payload);
        
        broker.publish("test_channel", message).await.unwrap();
        
        // Verify subscriber got it
        let received = timeout(Duration::from_millis(100), client.receive_message()).await;
        assert!(received.is_ok());
        
        // Verify ignoring client did NOT get it
        let ignored = timeout(Duration::from_millis(100), client_ignore.receive_message()).await;
        assert!(ignored.is_err()); // Timeout expected
    }

    #[tokio::test]
    async fn test_request_response() {
        let broker = Arc::new(IpcBroker::new(false));
        let config = ChannelConfig::default();
        broker.create_channel("rpc_channel", config).await.unwrap();
        
        // Register and subscribe server on main thread to avoid race condition
        let mut server = broker.register_client("server").await.unwrap();
        broker.subscribe("server", "rpc_channel").await.unwrap();

        // Start a server
        let broker_clone = broker.clone();
        tokio::spawn(async move {
            loop {
                if let Ok(req) = server.receive_message().await {
                    if let MessageType::Request = req.msg_type {
                        // Echo payload
                        let response = IpcMessage::new_response(&req.id, req.payload.clone());
                        // Ignore send errors in test loop
                        let _ = broker_clone.send_direct(&req.source, response).await;
                    }
                }
            }
        });
        
        // Make a request
        let payload = serde_json::json!({"val": 42});
        let req = IpcMessage::new_request("client", "rpc_channel", payload.clone());
        
        let response = broker.request_response("rpc_channel", req, Duration::from_millis(500)).await;
        
        assert!(response.is_ok());
        let response = response.unwrap();
        assert_eq!(response.payload, payload);
    }

    #[tokio::test]
    async fn test_unsubscribe() {
        let broker = IpcBroker::new(false);
        broker.create_channel("ch", ChannelConfig::default()).await.unwrap();
        let mut client = broker.register_client("c1").await.unwrap();
        
        broker.subscribe("c1", "ch").await.unwrap();
        broker.unsubscribe("c1", "ch").await.unwrap();
        
        let msg = IpcMessage::new_notification("s", "ch", serde_json::json!(null));
        broker.publish("ch", msg).await.unwrap();
        
        let res = timeout(Duration::from_millis(50), client.receive_message()).await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn test_version() {
        assert_eq!(version(), "1.0.0");
    }

    #[tokio::test]
    async fn test_error_display() {
        let error = IpcError::Timeout;
        assert_eq!(format!("{}", error), "Operation timed out");
    }

    #[tokio::test]
    async fn test_rate_limit_enforced() {
        let broker = IpcBroker::new(false);
        let config = ChannelConfig {
            rate_limit: Some(2),
            ..ChannelConfig::default()
        };
        broker.create_channel("limited", config).await.unwrap();

        let msg = || IpcMessage::new_notification("sender", "limited", serde_json::json!(null));

        assert!(broker.publish("limited", msg()).await.is_ok());
        assert!(broker.publish("limited", msg()).await.is_ok());
        assert_eq!(
            broker.publish("limited", msg()).await,
            Err(IpcError::RateLimitExceeded)
        );
    }

    #[tokio::test]
    async fn test_rate_limit_is_per_sender() {
        let broker = IpcBroker::new(false);
        let config = ChannelConfig {
            rate_limit: Some(1),
            ..ChannelConfig::default()
        };
        broker.create_channel("limited", config).await.unwrap();

        let msg_a = IpcMessage::new_notification("sender-a", "limited", serde_json::json!(null));
        let msg_b = IpcMessage::new_notification("sender-b", "limited", serde_json::json!(null));

        assert!(broker.publish("limited", msg_a).await.is_ok());
        // A different sender on the same channel has its own budget.
        assert!(broker.publish("limited", msg_b).await.is_ok());
    }
}