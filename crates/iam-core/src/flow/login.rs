//! Synthetic hosted login view. A trusted controller owns the flow and verifies proofs.
use super::{
    authentication::{EffectivePolicy, Minimum, Presentation, Provider, RealmAuthentication},
    Binding, Catalog, Error, Flow, Outcome, Signals, State, Step, Ticket,
};
use crate::{branding::Applied, notifications::Language, realm::RealmState};
use std::time::Instant;

pub struct Branding<'a> {
    pub client_name: &'a str,
    pub locale: &'a str,
    pub provider: Option<(Provider, &'a str)>,
}

pub struct Login {
    flow: Flow,
    policy: EffectivePolicy,
    name: String,
    language: Language,
    provider: Option<String>,
}

fn label(value: &str) -> Result<String, Error> {
    if value.trim().is_empty()
        || value.len() > 80
        || !value
            .chars()
            .all(|c| c.is_alphanumeric() || " .-&'".contains(c))
    {
        return Err(Error::Rejected);
    }
    Ok(value.replace('&', "&amp;").replace('\'', "&#39;"))
}

impl Login {
    /// Resolve branding from the authenticated catalog, never from URL parameters.
    pub fn begin(
        auth: &RealmAuthentication,
        state: RealmState,
        catalog: &Catalog,
        signals: Signals,
        deadline: Instant,
        branding: Branding<'_>,
    ) -> Result<Self, Error> {
        let policy = auth.effective(state, catalog)?;
        let name = label(branding.client_name)?;
        let language =
            Language::resolve(branding.locale, Language::English).map_err(|_| Error::Rejected)?;
        let provider = branding.provider.map(|(_, name)| label(name)).transpose()?;
        let flow = auth.start(
            state,
            catalog,
            signals.binding,
            deadline,
            Some(signals),
            branding.provider.map(|(p, _)| p),
        )?;
        Ok(Self {
            flow,
            policy,
            name,
            language,
            provider,
        })
    }

    pub fn state(&mut self, binding: Binding) -> Result<State, Error> {
        self.flow.state(binding)
    }

    /// Outcomes must be computed by a trusted verifier. Stop on policy change.
    pub fn apply(
        &mut self,
        auth: &RealmAuthentication,
        state: RealmState,
        catalog: &Catalog,
        binding: Binding,
        ticket: Ticket,
        outcome: Outcome,
    ) -> Result<State, Error> {
        if self.policy != auth.effective(state, catalog)? {
            return Err(Error::Rejected);
        }
        self.flow.apply(binding, ticket, outcome)
    }

    /// Apply a published theme. Every prompt and security notice comes from the
    /// same renderer. The generated style needs a matching CSP hash or nonce.
    pub fn render_branded(
        &mut self,
        auth: &RealmAuthentication,
        state: RealmState,
        catalog: &Catalog,
        binding: Binding,
        applied: Applied,
    ) -> Result<String, Error> {
        let logo = applied.logo.map_or(String::new(), |id| {
            format!(r#"<img src="{}" alt="" height="48">"#, id.path())
        });
        let style = format!("<style>{}</style>", applied.theme.css());
        self.page(auth, state, catalog, binding, &style, &logo)
    }

    /// Render text only, with no executable markup, identifiers or proof material.
    pub fn render(
        &mut self,
        auth: &RealmAuthentication,
        state: RealmState,
        catalog: &Catalog,
        binding: Binding,
    ) -> Result<String, Error> {
        self.page(auth, state, catalog, binding, "", "")
    }

    fn page(
        &mut self,
        auth: &RealmAuthentication,
        state: RealmState,
        catalog: &Catalog,
        binding: Binding,
        style: &str,
        logo: &str,
    ) -> Result<String, Error> {
        if self.policy != auth.effective(state, catalog)? {
            return Err(Error::Rejected);
        }
        let step = match self.flow.state(binding)? {
            State::Ready(t) | State::Challenged(t) => t.step(),
            _ => return Err(Error::Rejected),
        };
        let french = self.language == Language::French;
        let (lang, title, second) = if french {
            ("fr", "Connexion", "Authentification multifacteur requise")
        } else {
            ("en", "Sign in", "Multi-factor authentication required")
        };
        let layout = match self.policy.presentation {
            Presentation::Standard => "standard",
            Presentation::Compact => "compact",
        };
        let prompt = match (step, french) {
            (Step::Identify, false) => "Identify your account",
            (Step::Identify, true) => "Identifiez votre compte",
            (Step::Password, false) => "Verify your password",
            (Step::Password, true) => "Vérifiez votre mot de passe",
            (Step::Broker, false) => "Continue with",
            (Step::Broker, true) => "Continuer avec",
            (Step::Passkey, false) => "Use your passkey",
            (Step::Passkey, true) => "Utilisez votre clé d’accès",
            (Step::Mfa, false) => "Verify another factor",
            (Step::Mfa, true) => "Vérifiez un autre facteur",
            (Step::Consent, false) => "Review permissions",
            (Step::Consent, true) => "Vérifiez les autorisations",
        };
        let provider = if step == Step::Broker {
            self.provider.as_deref().ok_or(Error::Rejected)?
        } else {
            ""
        };
        let notice = if self.policy.minimum == Minimum::MultiFactor {
            format!("<p>{second}</p>")
        } else {
            String::new()
        };
        Ok(format!(
            r#"<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} · {}</title>{style}</head><body><main class="{layout}">{logo}<h1>{title} · {}</h1>{notice}<p role="status">{prompt} {provider}</p></main></body></html>"#,
            self.name, self.name
        ))
    }
}
