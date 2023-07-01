use reqwest::StatusCode;

pub const SCHEME: &str = "aspe";

pub const POST_URL_PATH: &str = "/.well-known/aspe/post";

pub const GET_ID_URL_PATH: &str = "/.well-known/aspe/id/";

pub const JWS_MIME: &str = "application/asp+jwt; charset=UTF-8";

pub const EXPECTED_HTTP_STATUS_CREATE: StatusCode = reqwest::StatusCode::CREATED;

pub const EXPECTED_HTTP_STATUS_UPDATE: StatusCode = reqwest::StatusCode::OK;

pub const EXPECTED_HTTP_STATUS_DELETE: StatusCode = reqwest::StatusCode::OK;
