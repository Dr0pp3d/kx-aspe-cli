use serde::Serialize;
use spinoff::{spinners, Color, Spinner};

use crate::{
    ariadne_profile::ProfileError, aspe_identifier::AspeIdentifier, constants,
    secretkey::SecretKeyError,
};

/// ASPE POST request actions
#[derive(Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestAction {
    Create,
    Update,
    Delete,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AspeRequestError {
    #[error("profile error")]
    Profile(#[from] ProfileError),

    #[error("secret key error")]
    SecretKey(#[from] SecretKeyError),

    #[error("HTTP request error")]
    HttpRequest(#[from] reqwest::Error),

    #[error("bad HTTP status (expected: {0}, found {1})")]
    BadHttpStatus(u16, u16),

    #[error("failed to serialize to string")]
    SerdePlain(#[from] serde_plain::Error),
}

pub async fn post_jws_to_aspe_uri(
    action: RequestAction,
    jws: String,
    aspe_uri: &AspeIdentifier,
) -> Result<(), AspeRequestError> {
    let domain = aspe_uri.domain_part.clone();
    let url = format!("https://{}{}", domain, constants::POST_URL_PATH);
    let client = reqwest::Client::new();
    let req = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, constants::JWS_MIME)
        .body(jws)
        .build()?;

    let spinner = Spinner::new(spinners::Dots, "Uploading profile...", Color::White);
    let res = client.execute(req).await;
    spinner.clear();

    let res = res?;

    let status = res.status();
    // let headers = res.headers();

    let expected_status = match action {
        RequestAction::Create => constants::EXPECTED_HTTP_STATUS_CREATE,
        RequestAction::Update => constants::EXPECTED_HTTP_STATUS_UPDATE,
        RequestAction::Delete => constants::EXPECTED_HTTP_STATUS_DELETE,
    };

    if status != expected_status {
        return Err(AspeRequestError::BadHttpStatus(
            expected_status.as_u16(),
            status.as_u16(),
        ));
    }

    Ok(())
}

pub async fn post_jws_to_domain(
    action: RequestAction,
    jws: String,
    domain: String,
) -> Result<(), AspeRequestError> {
    let url = format!("https://{}{}", &domain, constants::POST_URL_PATH);
    let client = reqwest::Client::new();
    let req = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, constants::JWS_MIME)
        .body(jws)
        .build()?;

    let spinner = Spinner::new(spinners::Dots, "Uploading profile...", Color::White);
    let res = client.execute(req).await;
    spinner.clear();

    let res = res?;

    let status = res.status();

    let expected_status = match action {
        RequestAction::Create => constants::EXPECTED_HTTP_STATUS_CREATE,
        RequestAction::Update => constants::EXPECTED_HTTP_STATUS_UPDATE,
        RequestAction::Delete => constants::EXPECTED_HTTP_STATUS_DELETE,
    };

    if status != expected_status {
        return Err(AspeRequestError::BadHttpStatus(
            expected_status.as_u16(),
            status.as_u16(),
        ));
    }

    Ok(())
}

pub async fn get(aspe: &AspeIdentifier) -> Result<String, AspeRequestError> {
    let url = format!(
        "https://{}{}{}",
        aspe.domain_part,
        constants::GET_ID_URL_PATH,
        aspe.local_part
    );

    let spinner = Spinner::new(spinners::Dots, "Receiving profile...", Color::White);
    let res = reqwest::get(url).await;
    spinner.clear();

    let res = res?;

    let status = res.status();
    let content = res.text().await?;

    if status != reqwest::StatusCode::OK {
        return Err(AspeRequestError::BadHttpStatus(
            reqwest::StatusCode::OK.as_u16(),
            status.as_u16(),
        ));
    }

    Ok(content)
}
