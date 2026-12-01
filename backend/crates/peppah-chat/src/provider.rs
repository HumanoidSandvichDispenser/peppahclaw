use std::time::Duration;

use crate::message::Message;
use futures::{StreamExt, stream::BoxStream};

pub enum Delta {
    Text(String),
    Done(Message),
}

/// A provider that can complete a conversation given a history of messages.
pub trait Provider: Send + Sync {
    fn complete<'a>(
        &'a self,
        history: &'a [Message],
    ) -> BoxStream<'a, Result<Delta, ProviderError>>;
}

/// An error that can occur during inference API request.
pub enum ProviderError {
    InvalidHistory,
}

pub struct MockProvider {
    /// The delay between each character during mock inference.
    pub char_delay: Duration,
}

impl Provider for MockProvider {
    /// Completes a conversation. It will repeat all user messages after the last assistant message,
    /// and then add a new assistant message.
    fn complete<'a>(
        &'a self,
        history: &'a [Message],
    ) -> BoxStream<'a, Result<Delta, ProviderError>> {
        if history.is_empty() {
            return futures::stream::once(async { Err(ProviderError::InvalidHistory) }).boxed();
        }

        // stubbed
        let is_user_message = |_: &Message| true;

        // get last assistant message
        let start = history
            .iter()
            .rposition(|m| !is_user_message(m))
            .map_or(0, |i| i + 1);

        let new_user_messages = history[start..].iter().filter(|m| is_user_message(m));

        // response plaintext should be each user message, queued join with separator
        let response_text = new_user_messages
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n---\n");

        let delay = self.char_delay;

        let chars = response_text.chars().collect::<Vec<_>>();
        let char_stream = futures::stream::iter(chars)
            .then(move |c| async move {
                tokio::time::sleep(delay).await;
                Ok(Delta::Text(c.to_string()))
            });

        let done = Message::new(response_text.clone());
        let done_stream = futures::stream::once(async move {
            Ok(Delta::Done(done))
        });

        char_stream.chain(done_stream).boxed()
    }
}
