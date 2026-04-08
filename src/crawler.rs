use reqwest::Client;
use scraper::{Html, Selector};
use std::collections::HashSet;
use url::Url;

pub struct Crawler {
    client: Client,
    base: Url,
    max_depth: usize,
}

impl Crawler {
    pub fn new(client: Client, base: Url, max_depth: usize) -> Self {
        Self { client, base, max_depth }
    }

    pub async fn crawl(&self) -> HashSet<String> {
        let mut visited: HashSet<String> = HashSet::new();
        let mut queue: Vec<(String, usize)> = vec![(self.base.to_string(), 0)];

        while let Some((url, depth)) = queue.pop() {
            if visited.contains(&url) || depth > self.max_depth {
                continue;
            }
            visited.insert(url.clone());

            let Ok(resp) = self.client.get(&url).send().await else { continue };
            let Ok(body) = resp.text().await else { continue };

            let doc = Html::parse_document(&body);
            let sel = Selector::parse("a[href]").unwrap();

            for el in doc.select(&sel) {
                let Some(href) = el.value().attr("href") else { continue };
                let Ok(resolved) = self.base.join(href) else { continue };

                // Stay on same host
                if resolved.host_str() != self.base.host_str() {
                    continue;
                }

                let normalized = resolved.to_string();
                if !visited.contains(&normalized) {
                    queue.push((normalized, depth + 1));
                }
            }
        }

        visited
    }
}
