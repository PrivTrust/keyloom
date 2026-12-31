//! Human-admin changes invalidate pending approvals, never the unsealed state.
use super::*;
use crate::identity::{Authorization, Role};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Token {
    credential_id: String,
    expires_at: u64,
}
async fn change(
    control: Control,
    actor: Authorization,
    f: impl FnOnce(&App, &Authorization) -> Result<(), &'static str> + Send + 'static,
) -> Response {
    let Ok(permit) = control.operator.capacity.clone().try_acquire_owned() else {
        return failure(StatusCode::TOO_MANY_REQUESTS, "overloaded");
    };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _gate = control
            .app
            .operation_lock
            .write()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if !control.app.identities.enabled()
            || !control.app.identities.revalidate(&actor)
            || !actor.has(Role::IdentityAdmin)
        {
            return Err(StatusCode::FORBIDDEN);
        }
        let result = f(&control.app, &actor);
        control.operator.clear_pending();
        result.map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        Ok(state(&control.app, &control.operator))
    });
    match task.await {
        Ok(Ok(value)) => Json(value).into_response(),
        Ok(Err(s)) => failure(s, "unavailable"),
        Err(_) => failure(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}
pub(super) async fn disable(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Identity>,
) -> Response {
    change(control, actor, move |app, actor| {
        app.identities
            .change(&app.store, &actor.id, &request.id, true)
    })
    .await
}
pub(super) async fn enable(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Identity>,
) -> Response {
    change(control, actor, move |app, actor| {
        app.identities
            .change(&app.store, &actor.id, &request.id, false)
    })
    .await
}
pub(super) async fn revoke_token(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    Json(request): Json<Token>,
) -> Response {
    change(control, actor, move |app, actor| {
        app.identities.revoke_token(
            &app.store,
            &actor.id,
            &request.credential_id,
            request.expires_at,
        )
    })
    .await
}
pub(super) async fn reload(
    State(control): State<Control>,
    axum::Extension(actor): axum::Extension<Authorization>,
    body: axum::body::Bytes,
) -> Response {
    if !body.is_empty() && body.as_ref() != b"{}" {
        return failure(StatusCode::BAD_REQUEST, "invalid_request");
    }
    change(control,actor,move |app,actor| {
        app.store.audit(&json!({"timestamp":now(),"plane":"operator","caller":actor.id,"operation":"identity_reload","state":"started"}))?;
        app.identities.reload(&app.store,&actor.id)
    }).await
}
