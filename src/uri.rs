use crate::model::ExportedLink;

pub struct Link<'a> {
    pub tag: Option<String>,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
    pub query: Vec<(&'a str, String)>,
}

impl Link<'_> {
    pub fn finish(self) -> ExportedLink {
        let credentials = match (self.user, self.password) {
            (Some(user), Some(password)) => format!(
                "{}:{}@",
                urlencoding::encode(user),
                urlencoding::encode(password)
            ),
            (Some(user), None) => format!("{}@", urlencoding::encode(user)),
            _ => String::new(),
        };
        let query = self
            .query
            .iter()
            .map(|(key, value)| format!("{key}={}", urlencoding::encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        let query = if query.is_empty() {
            String::new()
        } else {
            format!("?{query}")
        };

        ExportedLink {
            tag: self.tag,
            uri: format!(
                "{}://{}{}:{}{}",
                self.scheme, credentials, self.host, self.port, query
            ),
        }
    }
}
