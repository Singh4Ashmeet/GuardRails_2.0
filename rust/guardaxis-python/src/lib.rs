use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use guardaxis_core::{
    AuthorizationRequest, DecisionAction, GuardAxisCore, KeyState, PolicyBundle, TrustedKey,
};
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use serde_json::Value;
use std::collections::BTreeMap;

fn decision_action(action: DecisionAction) -> &'static str {
    match action {
        DecisionAction::Allow => "ALLOW",
        DecisionAction::Deny => "DENY",
        DecisionAction::RequireReview => "REQUIRE_REVIEW",
        DecisionAction::RestrictTool => "RESTRICT_TOOL",
        DecisionAction::Sanitize => "SANITIZE",
        DecisionAction::NotApplicable => "NOT_APPLICABLE",
        DecisionAction::Error => "ERROR",
    }
}

#[pyclass]
struct Core {
    inner: GuardAxisCore,
}

#[pymethods]
impl Core {
    #[new]
    #[pyo3(signature = (tenant_id = "local", application_id = "guardaxis-sdk"))]
    fn new(tenant_id: &str, application_id: &str) -> PyResult<Self> {
        if tenant_id.trim().is_empty() || application_id.trim().is_empty() {
            return Err(PyValueError::new_err(
                "tenant_id and application_id are required",
            ));
        }
        Ok(Self {
            inner: GuardAxisCore::new(tenant_id, application_id),
        })
    }

    fn health(&self) -> PyResult<String> {
        let active_policy_error = self
            .inner
            .validate_active_policy_at(time::OffsetDateTime::now_utc())
            .err();
        serde_json::to_string(&serde_json::json!({
            "status": if active_policy_error.is_none() { "ready" } else { "not_ready" },
            "version": self.inner.core_version(),
            "policy_version": self.inner.active_policy_version(),
            "policy_digest": self.inner.active_policy_digest(),
            "active_policy_valid": active_policy_error.is_none(),
            "active_policy_error": active_policy_error.as_ref().map(ToString::to_string),
        }))
        .map_err(|error| PyRuntimeError::new_err(error.to_string()))
    }

    #[pyo3(signature = (key_id, public_key_b64, state = "active", not_before = None, expires_at = None))]
    fn add_trusted_policy_key(
        &mut self,
        key_id: &str,
        public_key_b64: &str,
        state: &str,
        not_before: Option<&str>,
        expires_at: Option<&str>,
    ) -> PyResult<()> {
        let decoded = URL_SAFE_NO_PAD
            .decode(public_key_b64)
            .map_err(|_| PyValueError::new_err("invalid trusted policy key encoding"))?;
        let public_key: [u8; 32] = decoded
            .try_into()
            .map_err(|_| PyValueError::new_err("trusted policy key must be 32 bytes"))?;
        let key_state = match state.to_ascii_lowercase().as_str() {
            "active" => KeyState::Active,
            "retiring" => KeyState::Retiring,
            "revoked" => KeyState::Revoked,
            "compromised" => KeyState::Compromised,
            _ => {
                return Err(PyValueError::new_err(
                    "unsupported trusted policy key state",
                ))
            }
        };
        self.inner.add_trusted_key(TrustedKey {
            key_id: key_id.to_string(),
            public_key,
            state: key_state,
        });
        if not_before.is_some() || expires_at.is_some() {
            self.inner
                .set_trusted_key_validity(
                    key_id,
                    parse_timestamp(not_before)?,
                    parse_timestamp(expires_at)?,
                )
                .map_err(|error| PyValueError::new_err(error.to_string()))?;
        }
        Ok(())
    }

    fn activate_failure_policy(&mut self, bundle_json: &str) -> PyResult<String> {
        self.inner
            .activate_failure_policy_json(bundle_json, time::OffsetDateTime::now_utc())
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn activate_signed_application_policy(&mut self, bundle_json: &str) -> PyResult<String> {
        let bundle: PolicyBundle = serde_json::from_str(bundle_json).map_err(|error| {
            PyValueError::new_err(format!("invalid application policy: {error}"))
        })?;
        self.inner
            .activate_signed_bundle(bundle)
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn activate_signed_application_policy_at(
        &mut self,
        bundle_json: &str,
        now_rfc3339: &str,
    ) -> PyResult<String> {
        let bundle: PolicyBundle = serde_json::from_str(bundle_json).map_err(|error| {
            PyValueError::new_err(format!("invalid application policy: {error}"))
        })?;
        let now = parse_timestamp(Some(now_rfc3339))?
            .ok_or_else(|| PyValueError::new_err("activation time is required"))?;
        self.inner
            .activate_signed_bundle_at(bundle, now)
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn inspect_input(&self, message: &str) -> PyResult<String> {
        serialize_decision(self.inner.inspect_input(message))
    }

    fn inspect_input_at(&self, message: &str, now_rfc3339: &str) -> PyResult<String> {
        let now = parse_timestamp(Some(now_rfc3339))?
            .ok_or_else(|| PyValueError::new_err("inspection time is required"))?;
        serialize_decision(self.inner.inspect_input_at(message, now))
    }

    fn inspect_output(&self, message: &str) -> PyResult<String> {
        serialize_decision(self.inner.inspect_output(message))
    }

    fn inspect_tool_call(&self, tool_name: &str, arguments_json: &str) -> PyResult<String> {
        let arguments: Value = serde_json::from_str(arguments_json)
            .map_err(|error| PyValueError::new_err(error.to_string()))?;
        serialize_decision(self.inner.inspect_tool_call(tool_name, &arguments))
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_action(
        &self,
        action: &str,
        subject_id: &str,
        resource: &str,
        roles: Vec<String>,
        required_evidence: Vec<String>,
        evidence: Vec<(String, String)>,
        explicit_denials: Vec<String>,
    ) -> PyResult<String> {
        let request = AuthorizationRequest {
            action: action.to_string(),
            subject_id: subject_id.to_string(),
            resource: resource.to_string(),
            roles,
            required_evidence,
            evidence: evidence.into_iter().collect::<BTreeMap<_, _>>(),
            explicit_denials,
        };
        serde_json::to_string(&self.inner.authorize_action(&request))
            .map_err(|error| PyRuntimeError::new_err(error.to_string()))
    }
}

fn parse_timestamp(value: Option<&str>) -> PyResult<Option<time::OffsetDateTime>> {
    value
        .map(|raw| {
            time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
                .map_err(|error| {
                    PyValueError::new_err(format!("invalid trusted-key timestamp: {error}"))
                })
        })
        .transpose()
}

fn serialize_decision(decision: guardaxis_core::Decision) -> PyResult<String> {
    serde_json::to_string(&serde_json::json!({
        "action": decision_action(decision.action),
        "allowed": decision.allowed,
        "reason_code": decision.reason_code,
        "policy_version": decision.policy_version,
        "canonical_sha256": decision.canonical_sha256,
        "sanitized_content": decision.sanitized_content,
    }))
    .map_err(|error| PyRuntimeError::new_err(error.to_string()))
}

#[pymodule]
fn guardaxis_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<Core>()?;
    Ok(())
}
