//! Capteur distant : envoie ses observations à la console, par lots, en HTTPS.

use crate::model::Observation;
use anyhow::{ensure, Context, Result};
use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

const BATCH: usize = 500;
/// Au-delà, les observations les plus anciennes sont abandonnées si la console ne répond pas.
const BACKLOG: usize = 20_000;

pub struct Sender {
    agent: ureq::Agent,
    url: String,
    token: String,
}

impl Sender {
    /// `ca` : certificat de la console (auto-signé ou autorité interne), au format PEM.
    pub fn new(console: &str, token: String, ca: &std::path::Path) -> Result<Sender> {
        ensure!(
            console.starts_with("https://"),
            "la console doit être en https://"
        );
        let pem = std::fs::read(ca).with_context(|| format!("lecture de {}", ca.display()))?;
        let certificate = Certificate::from_pem(&pem).context("certificat PEM invalide")?;
        let tls = TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&[certificate]))
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        Ok(Sender {
            agent,
            url: format!("{}/api/ingest", console.trim_end_matches('/')),
            token,
        })
    }

    pub fn send(&self, batch: &[Observation]) -> Result<()> {
        let body = serde_json::to_vec(batch)?;
        self.agent
            .post(&self.url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json")
            .send(&body[..])?;
        Ok(())
    }

    /// Vide le canal jusqu'à sa fermeture. L'adresse du client est retirée avant tout envoi.
    /// Rend le nombre d'observations qui n'ont pas pu être transmises.
    pub fn run(&self, input: Receiver<Observation>) -> u64 {
        let mut queue: VecDeque<Observation> = VecDeque::new();
        let mut last = Instant::now();
        let mut lost = 0u64;
        loop {
            let closed = match input.recv_timeout(Duration::from_millis(200)) {
                Ok(o) => {
                    if queue.len() == BACKLOG {
                        queue.pop_front();
                        lost += 1;
                    }
                    queue.push_back(Observation { client: None, ..o });
                    false
                }
                Err(RecvTimeoutError::Timeout) => false,
                Err(RecvTimeoutError::Disconnected) => true,
            };
            let due = last.elapsed() >= Duration::from_secs(1);
            if !queue.is_empty() && (queue.len() >= BATCH || due || closed) {
                let batch: Vec<_> = queue.iter().take(BATCH).cloned().collect();
                match self.send(&batch) {
                    Ok(()) => {
                        queue.drain(..batch.len());
                    }
                    Err(e) => {
                        eprintln!(
                            "envoi à la console impossible ({} en attente, {lost} perdues) : {e:#}",
                            queue.len()
                        );
                        if closed {
                            return lost + queue.len() as u64;
                        }
                        std::thread::sleep(Duration::from_secs(2));
                    }
                }
                last = Instant::now();
            }
            if closed && queue.is_empty() {
                return lost;
            }
        }
    }
}
