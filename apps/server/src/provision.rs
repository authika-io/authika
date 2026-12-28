//! `authika-server provision` creates realms, clients and accounts.
//! For operators with the application's database role. There is no admin API yet.
use crate::config::Config;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use iam_core::{
    notifications::Language,
    organization::RealmUser,
    password_policy::Screening,
    postgres::{
        clients::PublicClient,
        sign_in::{Failure, SignIn},
        RealmRepository, RepositoryError,
    },
    realm::RealmSlug,
};
use std::io::{BufRead, Read};
use uuid::Uuid;

const USAGE: &str = "Expected provision realm SLUG, provision client SLUG CLIENT CALLBACK, \
                     provision secret SLUG CLIENT, provision logout SLUG CLIENT ADDRESS, \
                     provision sender SLUG ADDRESS NAME, provision sender SLUG off, \
                     provision address SLUG LOGIN ADDRESS LANGUAGE, \
                     provision source SLUG ISSUER CLIENT, provision source SLUG off \
                     or provision password SLUG LOGIN with the password on standard input";
pub const MINIMUM: usize = 15;

fn stored(error: RepositoryError) -> &'static str {
    match error {
        RepositoryError::Conflict => "It already exists",
        RepositoryError::InvalidRegistration | RepositoryError::InvalidId => {
            "The database rejected an identifier or callback"
        }
        RepositoryError::Unavailable => "The realm is missing or disabled",
        RepositoryError::Internal => "The database is unavailable or not migrated",
    }
}

/// Catches keyboard mashing only. There is no breached password list yet.
pub fn screen(password: &str) -> Screening {
    let distinct: std::collections::HashSet<char> = password.chars().collect();
    if distinct.len() < 6 {
        Screening::Blocked
    } else {
        Screening::Clear
    }
}

/// One line, so that the password never appears in the process list.
fn read_password() -> Result<String, &'static str> {
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(2048)
        .read_line(&mut line)
        .map_err(|_| "Could not read the password")?;
    let end = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(end);
    Ok(line)
}

async fn source(service: &SignIn<'_>, arguments: &[&str]) -> Result<(), &'static str> {
    let refused = |failure| match failure {
        Failure::Denied => "The issuer or client is not usable",
        Failure::Unavailable => "The database is unavailable or not migrated",
    };
    if let [issuer, client] = arguments[..] {
        service
            .enable_source(issuer, client)
            .await
            .map_err(refused)?;
        println!("Accounts of this source move here when their owner signs in");
    } else {
        service.disable_source().await.map_err(refused)?;
        println!("No more accounts move to this realm. Moved accounts stay");
    }
    Ok(())
}

async fn email(service: &SignIn<'_>, arguments: &[&str]) -> Result<(), &'static str> {
    let refused = |failure| match failure {
        Failure::Denied => "The address or name is not usable, or the account is disabled",
        Failure::Unavailable => "The database is unavailable or not migrated",
    };
    match arguments[..] {
        ["sender", _, "off"] => {
            service.disable_email().await.map_err(refused)?;
            println!("Email is off for this realm");
        }
        ["sender", _, address, name] => {
            service.enable_email(address, name).await.map_err(refused)?;
            println!("Email is on for this realm. Start authika-server email to send");
        }
        ["address", _, login, address, language] => {
            let language = match language {
                "en" => Language::English,
                "fr" => Language::French,
                _ => return Err("The language must be en or fr"),
            };
            let user = service
                .account(login)
                .await
                .map_err(refused)?
                .ok_or("There is no active account with this login name")?;
            service
                .set_contact(user, address, language)
                .await
                .map_err(refused)?;
            println!("Address stored. Whoever reads this mailbox can reset the password");
        }
        _ => return Err(USAGE),
    }
    Ok(())
}

pub async fn run(settings: Config, arguments: &[String]) -> Result<(), &'static str> {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let (kind, slug) = match arguments[..] {
        [kind @ "realm", slug]
        | [kind @ ("sender" | "source"), slug, "off"]
        | [kind @ ("client" | "logout" | "sender" | "source"), slug, _, _]
        | [kind @ "address", slug, _, _, _]
        | [kind @ ("password" | "secret"), slug, _] => (kind, slug),
        _ => return Err(USAGE),
    };
    let slug = RealmSlug::parse(slug).map_err(|_| "Invalid realm name")?;
    let url = settings
        .database_url
        .ok_or("AUTHIKA_DATABASE_URL is required for provisioning")?;
    let options = url
        .parse()
        .map_err(|_| "AUTHIKA_DATABASE_URL is not usable")?;
    let repository = RealmRepository::connect(options).await.map_err(stored)?;
    if kind == "realm" {
        repository
            .create(Uuid::new_v4(), &slug)
            .await
            .map_err(stored)?;
        println!("Created");
        return Ok(());
    }
    let scope = repository
        .public_route(&slug)
        .await
        .map_err(stored)?
        .ok_or("The realm is missing or disabled")?;
    let service = SignIn {
        repository: &repository,
        scope,
    };
    if kind == "source" {
        return source(&service, &arguments[2..]).await;
    }
    if kind == "sender" || kind == "address" {
        return email(&service, &arguments).await;
    }
    if kind != "password" {
        let client =
            PublicClient::parse(service.realm(), "public", arguments[2]).map_err(stored)?;
        let refused = |failure| match failure {
            Failure::Denied => {
                "The client is missing or disabled, or the address is invalid or already registered"
            }
            Failure::Unavailable => "The database is unavailable or not migrated",
        };
        match kind {
            "client" => {
                repository
                    .register_client(scope, client, arguments[3])
                    .await
                    .map_err(stored)?;
                println!("Created");
            }
            "logout" => {
                service
                    .add_logout_redirect(client, arguments[3])
                    .await
                    .map_err(refused)?;
                println!("Created");
            }
            _ => {
                let secret = service.rotate_secret(client).await.map_err(refused)?;
                // The only copy. A previous secret keeps working for five minutes.
                println!("{}", URL_SAFE_NO_PAD.encode(secret.into_bytes()));
            }
        }
        return Ok(());
    }
    let login = arguments[2];
    let password = read_password()?;
    if password.to_lowercase().contains(login) {
        return Err("The password must not contain the login name");
    }
    let known = service
        .account(login)
        .await
        .map_err(|_| "The database is unavailable or not migrated")?;
    let user = match known {
        Some(user) => user,
        None => {
            let user = RealmUser {
                realm: service.realm(),
                user: Uuid::new_v4(),
            };
            repository
                .create_user(scope, user, login)
                .await
                .map_err(stored)?;
            user
        }
    };
    service
        .set_password(user, MINIMUM, password, screen)
        .await
        .map_err(|failure| match failure {
            Failure::Denied => {
                "The password was refused. Use 15 to 256 characters that this account has not used recently"
            }
            Failure::Unavailable => "The database is unavailable",
        })?;
    println!("Password set. Earlier sessions of this account have ended");
    Ok(())
}
