//! `authika-server email` sends queued messages until it is stopped. Run it as
//! a separate process, so that provider credentials never reach the web server.
mod provider;

use crate::config::EmailSettings;
use iam_core::{
    notifications::{Mailbox, ResetPage, Status},
    postgres::{
        email::{Claim, Job, Outbox},
        RealmRepository,
    },
    realm::RealmState,
};
use provider::Channel;
use std::{sync::Arc, time::Duration};
use tokio::{
    signal::unix::{signal, SignalKind},
    sync::watch,
};

/// One attempt, connection included. A stopping worker finishes open attempts.
const TIMEOUT: Duration = Duration::from_secs(20);
const WORKERS: usize = 4;
const POLL: Duration = Duration::from_secs(2);
const OUTAGE: Duration = Duration::from_secs(5);

/// Blocking network work. None means that the message could not be built.
fn send(channel: &Channel, origin: &str, job: Job) -> Option<Status> {
    let realm = job.intent.key.realm;
    let page = ResetPage::new(origin, &job.slug).ok()?;
    let provider = channel.provider(realm, job.sender, job.recipient).ok()?;
    Mailbox::new(realm, &job.label, TIMEOUT, provider)
        .ok()?
        .with_reset_page(page)
        .send(RealmState::Active, job.intent)
        .ok()
}

async fn work(
    repository: Arc<RealmRepository>,
    channel: Arc<Channel>,
    origin: Arc<str>,
    mut stop: watch::Receiver<bool>,
) {
    let outbox = Outbox {
        repository: &repository,
    };
    while !*stop.borrow() {
        let wait = match outbox.claim().await {
            Ok(Claim::Send(job)) => {
                let (channel, origin) = (channel.clone(), origin.clone());
                let sent = (*job).clone();
                let sent = tokio::task::spawn_blocking(move || send(&channel, &origin, sent));
                // After a panic nobody knows what the provider received.
                let status = sent.await.unwrap_or(Some(Status::Unknown));
                record(&outbox, &job, status).await;
                continue;
            }
            Ok(Claim::Closed) => continue,
            Ok(Claim::Idle) => POLL,
            Err(_) => {
                eprintln!("{{\"event\":\"email\",\"error\":\"database\"}}");
                OUTAGE
            }
        };
        tokio::select! {
            _ = stop.changed() => {}
            () = tokio::time::sleep(wait) => {}
        }
    }
}

/// If this fails the message stays unknown, which is never sent again.
async fn record(outbox: &Outbox<'_>, job: &Job, status: Option<Status>) {
    // A message that cannot be built never reached the provider.
    let status = status.unwrap_or(Status::Permanent);
    let mut result = "unrecorded";
    for delay in [0, 1, 4] {
        tokio::time::sleep(Duration::from_secs(delay)).await;
        if let Ok(state) = outbox.finish(job, status).await {
            result = state;
            break;
        }
    }
    // Opaque identifiers only. No address, name or link.
    println!(
        "{{\"event\":\"email\",\"realm\":\"{}\",\"message\":\"{}\",\"template\":\"{}\",\"attempt\":{},\"result\":\"{result}\"}}",
        job.intent.key.realm,
        job.intent.key.intent,
        job.template(),
        job.attempt,
    );
}

pub async fn run(settings: EmailSettings) -> Result<(), String> {
    let channel = Arc::new(Channel::load(&settings.file)?);
    let options = settings
        .database_url
        .parse()
        .map_err(|_| "AUTHIKA_DATABASE_URL is not usable")?;
    let failed = |_| "The email worker could not handle signals";
    let mut terminate = signal(SignalKind::terminate()).map_err(failed)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(failed)?;
    let repository = RealmRepository::connect(options)
        .await
        .map_err(|_| "The email worker could not connect to the database")?;
    let (repository, origin) = (Arc::new(repository), Arc::from(settings.origin));
    let (stopping, stop) = watch::channel(false);
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            tokio::spawn(work(
                repository.clone(),
                channel.clone(),
                Arc::clone(&origin),
                stop.clone(),
            ))
        })
        .collect();
    println!("{{\"event\":\"email\",\"started\":true}}");
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    stopping.send_replace(true);
    for worker in workers {
        worker.await.map_err(|_| "An email worker failed")?;
    }
    Ok(())
}
