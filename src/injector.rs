use reqwest::Client;
use scraper::{Html, Selector};
use url::Url;

/// Returns Vec<(param_name, injected_url)> — one entry per query parameter.
pub fn inject_url_params(original: &str, payload: &str) -> Vec<(String, String)> {
    let Ok(base) = Url::parse(original) else { return vec![] };

    let pairs: Vec<(String, String)> = base
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    if pairs.is_empty() {
        return vec![];
    }

    pairs
        .iter()
        .enumerate()
        .map(|(i, (target_key, _))| {
            let mut url = base.clone();
            url.set_query(None);
            {
                let mut q = url.query_pairs_mut();
                for (j, (k, v)) in pairs.iter().enumerate() {
                    if j == i {
                        q.append_pair(k, payload);
                    } else {
                        q.append_pair(k, v);
                    }
                }
            }
            (target_key.clone(), url.to_string())
        })
        .collect()
}

pub struct ExtractedForm {
    pub action: String,
    pub method: String,
    /// (field_name, original_value)
    pub fields: Vec<(String, String)>,
}

pub async fn extract_forms(client: &Client, url: &str) -> Vec<ExtractedForm> {
    let body = match client.get(url).send().await {
        Ok(r) => r.text().await.unwrap_or_default(),
        Err(_) => return vec![],
    };

    let doc = Html::parse_document(&body);
    let form_sel = Selector::parse("form").unwrap();
    let input_sel = Selector::parse("input, textarea, select").unwrap();
    let base = Url::parse(url).ok();

    doc.select(&form_sel)
        .filter_map(|form| {
            let action_raw = form.value().attr("action").unwrap_or(url);
            let action = base
                .as_ref()
                .and_then(|b| b.join(action_raw).ok())
                .map(|u| u.to_string())
                .unwrap_or_else(|| action_raw.to_string());

            let method = form
                .value()
                .attr("method")
                .unwrap_or("get")
                .to_uppercase();

            let fields: Vec<(String, String)> = form
                .select(&input_sel)
                .filter_map(|input| {
                    let name = input.value().attr("name")?;
                    let value = input.value().attr("value").unwrap_or("test");
                    Some((name.to_string(), value.to_string()))
                })
                .collect();

            if fields.is_empty() {
                return None;
            }

            Some(ExtractedForm { action, method, fields })
        })
        .collect()
}

/// Returns Vec<(field_name, form_data)> — one submission per field with payload injected.
pub fn inject_form_fields(
    form: &ExtractedForm,
    payload: &str,
) -> Vec<(String, Vec<(String, String)>)> {
    form.fields
        .iter()
        .enumerate()
        .map(|(i, (target, _))| {
            let data: Vec<(String, String)> = form
                .fields
                .iter()
                .enumerate()
                .map(|(j, (k, v))| {
                    if j == i {
                        (k.clone(), payload.to_string())
                    } else {
                        (k.clone(), v.clone())
                    }
                })
                .collect();
            (target.clone(), data)
        })
        .collect()
}
