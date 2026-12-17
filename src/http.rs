//! The one place that talks to the network.

use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::time::Duration;

pub fn agent(timeout: Duration) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        // No redirects: the secret in a request must not travel to another host.
        .max_redirects(0)
        .max_redirects_will_error(true)
        .build()
        .into()
}

/// Sends JSON and ignores the answer.
pub fn post(agent: &ureq::Agent, url: &str, headers: &[(&str, &str)], body: &Value) -> Result<()> {
    request(agent, url, headers, body).map(drop)
}

/// Requests an address and ignores the answer.
pub fn ping(agent: &ureq::Agent, url: &str) -> Result<()> {
    finish(agent.get(url).call()).map(drop)
}

/// Sends JSON and reads a JSON answer of at most 1 MB.
pub fn ask(
    agent: &ureq::Agent,
    url: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> Result<Value> {
    let mut response = request(agent, url, headers, body)?;
    let body = response.body_mut().with_config().limit(1 << 20);
    body.read_json()
        .ok()
        .context("the answer is not valid JSON")
}

fn request(
    agent: &ureq::Agent,
    url: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> Result<Response> {
    let mut request = agent.post(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    finish(request.send_json(body))
}

/// An unexpected HTTP status.
#[derive(Debug)]
pub struct Answered(pub u16);

impl std::fmt::Display for Answered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the server answered {}", self.0)
    }
}

impl std::error::Error for Answered {}

/// Whether the other side did not like this message. Another one may work.
pub fn refused(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref(), Some(Answered(400 | 413 | 422)))
}

type Response = ureq::http::Response<ureq::Body>;

fn finish(result: Result<Response, ureq::Error>) -> Result<Response> {
    // Never print the error as it is: it can contain the address, and that can be a secret.
    match result {
        Ok(response) => Ok(response),
        Err(ureq::Error::StatusCode(401 | 403)) => bail!("the key was refused"),
        Err(ureq::Error::StatusCode(429)) => bail!("too many requests"),
        Err(ureq::Error::StatusCode(code)) => Err(Answered(code).into()),
        Err(ureq::Error::Timeout(_)) => bail!("no answer in time"),
        Err(ureq::Error::HostNotFound) => bail!("the host was not found"),
        Err(ureq::Error::BadUri(_)) => bail!("the address is not valid"),
        Err(_) => bail!("cannot connect"),
    }
}

/// A key may only travel encrypted, or not leave this computer.
pub fn check_url(url: &str, has_key: bool) -> Result<()> {
    let local = ["http://localhost", "http://127.0.0.1", "http://[::1]"]
        .iter()
        .any(|prefix| {
            url.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/']))
        });
    if url.starts_with("https://") || local || (url.starts_with("http://") && !has_key) {
        return Ok(());
    }
    bail!("the address must start with https://");
}

#[cfg(test)]
mod tests {
    use super::check_url;

    #[test]
    fn keys_need_encryption() {
        assert!(check_url("https://a.test/v1", true).is_ok());
        assert!(check_url("http://localhost:11434/v1", true).is_ok());
        assert!(check_url("http://ollama:11434/v1", false).is_ok());
        assert!(check_url("http://a.test/v1", true).is_err());
        assert!(check_url("http://localhost.evil.test/", true).is_err());
        assert!(check_url("ftp://a.test", false).is_err());
    }
}
