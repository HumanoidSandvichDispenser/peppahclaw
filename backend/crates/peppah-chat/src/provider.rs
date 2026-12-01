use std::time::Duration;

use crate::message::{Message, MessageRole};
use futures::{StreamExt, stream::BoxStream};

/// A delta that can be streamed from a provider.
pub enum Delta {
    /// A chunk of text that is part of the response.
    Text(String),
    /// The final message that completes the response.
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

        let is_user_message = |m: &Message| matches!(m.role, MessageRole::User);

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
        let char_stream = futures::stream::iter(chars).then(move |c| async move {
            tokio::time::sleep(delay).await;
            Ok(Delta::Text(c.to_string()))
        });

        let done = Message::new(response_text.clone(), MessageRole::Assistant);
        let done_stream = futures::stream::once(async move { Ok(Delta::Done(done)) });

        char_stream.chain(done_stream).boxed()
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use futures::StreamExt;

    #[tokio::test]
    async fn complete_should_stream_text() {
        let provider = MockProvider {
            char_delay: Duration::from_millis(0),
        };

        let history = vec![
            Message::new("Hello", MessageRole::User),
            Message::new("Hi there!", MessageRole::Assistant),
            Message::new("How are you?", MessageRole::User),
        ];

        let mut stream = provider.complete(&history);

        let mut result_text = String::new();
        let mut done_text = String::new();
        while let Some(result) = stream.next().await {
            match result {
                Ok(Delta::Text(text)) => result_text.push_str(&text),
                Ok(Delta::Done(msg)) => done_text = msg.content,
                Err(_) => panic!("Unexpected error"),
            }
        }

        assert_eq!(result_text, done_text);
    }

    #[tokio::test]
    async fn complete_should_return_entire_message_on_done() {
        let provider = MockProvider {
            char_delay: Duration::from_millis(0),
        };

        let history = vec![
            Message::new("Hello", MessageRole::User),
            Message::new("Hi there!", MessageRole::Assistant),
            Message::new("How are you?", MessageRole::User),
        ];

        let mut stream = provider.complete(&history);

        let mut result_text = String::new();
        while let Some(result) = stream.next().await {
            match result {
                Ok(Delta::Text(text)) => result_text.push_str(&text),
                Ok(Delta::Done(message)) => {
                    assert_eq!(message.content, result_text);
                    assert!(matches!(message.role, MessageRole::Assistant));
                }
                Err(_) => panic!("Unexpected error"),
            }
        }

        assert_eq!(result_text, "How are you?");
    }
}
