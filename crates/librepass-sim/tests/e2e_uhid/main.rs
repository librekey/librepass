//! Browser end-to-end tests of the simulator's passkey feature.
//!
//! A real Chrome talks to a real relying party, and the authenticator is the
//! LibrePass simulator exposed as a virtual FIDO HID device through
//! `/dev/uhid`. Nothing between the browser and the authenticator is faked:
//! the CTAPHID frames cross the kernel's uhid/hidraw path exactly as they
//! would with a USB key.
//!
//! The relying party is anycms-user's own `webauthn_e2e` example (the
//! `anycms-user` WebAuthn stack serving the React test site in `e2e/web`), so
//! the code under test on the web side is the library's own example.
//!
//! The tests play both ends. On the device side they read the OLED state and
//! press the virtual keypad (`#` confirms, `*` declines, the PIN is typed);
//! on the web side they click the React app, answer the dialogs of the
//! browser itself with xdotool, and assert what the relying party concluded.
//!
//! Prerequisites (see `e2e/README.md`): Linux with a writable `/dev/uhid`
//! (`just udev-install`), Chrome/Chromium, Xvfb and xdotool, an anycms-user
//! checkout next to the LibreKey workspace, and the example and web app
//! built by `just e2e`. Start everything with `just e2e`; tests are
//! serialised because they share the virtual device.

#[macro_use]
mod support;

use serde_json::json;

use support::{BrowserAction, Env, Outcome, Touch, flag_names, ok, page_error, serial, summary};

/// authenticatorData flags: user present.
const UP: u64 = 0x01;
/// authenticatorData flags: user verified.
const UV: u64 = 0x04;
/// authenticatorData flags: attested credential data present.
const AT: u64 = 0x40;

/// Start a fresh environment for the test and open the test site.
fn boot(name: &str) -> Env {
    let mut env =
        Env::start(name).unwrap_or_else(|e| panic!("cannot start the e2e environment: {e}"));
    env.open_app()
        .unwrap_or_else(|e| panic!("the test site did not load: {e}"));
    env
}

/// Sign in with the password (no second factor bound yet).
fn password_sign_in(env: &mut Env) -> Outcome {
    let out = ok(env.act("password-login", Touch::Approve), env);
    check!(
        env,
        out,
        summary(&out, "mfa_required") == json!(false),
        "password sign-in needed a second factor"
    );
    check!(
        env,
        out,
        summary(&out, "username") == json!("admin"),
        "signed in as the wrong user"
    );
    out
}

/// The authenticator-data flags reported by an enrolment or sign-in.
fn flags(out: &Outcome) -> u64 {
    summary(out, "flags")
        .as_u64()
        .unwrap_or_else(|| panic!("outcome without flags: {out}"))
}

fn flags_are(out: &Outcome, expected: u64) -> bool {
    flags(out) == expected
}

/// Whether the device showed a prompt containing `text` during the last action.
fn device_showed(env: &Env, text: &str) -> bool {
    env.steps().iter().any(|step| step.prompt.contains(text))
}

#[test]
fn passkey_enrolment_then_passkey_sign_in() {
    let _serial = serial();
    let mut env = boot("passkey_sign_in");
    password_sign_in(&mut env);

    // Bind a passkey. The device is brand new, so it first asks for a PIN to
    // be set (twice), then for touch.
    let out = ok(env.act("enroll-passkey", Touch::Approve), &mut env);
    check!(
        env,
        out,
        flags_are(&out, UP | UV | AT),
        "enrolment flags are {}, expected UP|UV|AT",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        summary(&out, "transports") == json!(["usb"]),
        "the RP-side browser reported transports other than usb"
    );
    check!(
        env,
        out,
        summary(&out, "excludeCredentials") == json!(0),
        "a first enrolment must not carry excludeCredentials"
    );
    check!(
        env,
        out,
        device_showed(&env, "new PIN")
            && device_showed(&env, "repeat PIN")
            && device_showed(&env, "Register?"),
        "the device should ask for a new PIN, a repeat and touch: {:?}",
        env.steps()
    );

    // The relying party now lists one active passkey.
    let out = ok(env.act("list-factors", Touch::Approve), &mut env);
    let factors = summary(&out, "factors")
        .as_array()
        .cloned()
        .unwrap_or_default();
    check!(
        env,
        out,
        factors.len() == 1,
        "expected one bound factor, got {factors:?}"
    );
    check!(
        env,
        out,
        factors[0]["factor_type"] == "webauthn" && factors[0]["status"] == "active",
        "the factor is not an active webauthn factor: {}",
        factors[0]
    );

    // Sign in with the passkey alone: PIN + touch on the device.
    ok(env.act("logout", Touch::Approve), &mut env);
    let out = ok(env.act("passkey-login", Touch::Approve), &mut env);
    check!(
        env,
        out,
        summary(&out, "username") == json!("admin"),
        "signed in as the wrong user"
    );
    check!(
        env,
        out,
        flags_are(&out, UP | UV),
        "sign-in flags are {}, expected UP|UV",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        summary(&out, "userVerification") == json!("required"),
        "passkey sign-in should require UV"
    );
    check!(
        env,
        out,
        device_showed(&env, "enter PIN") && device_showed(&env, "Sign in?"),
        "the device should ask for the PIN and touch: {:?}",
        env.steps()
    );

    // The session the RP issued works.
    let out = ok(env.act("me", Touch::Approve), &mut env);
    check!(
        env,
        out,
        summary(&out, "username") == json!("admin"),
        "the session token is not valid for /user/me"
    );
}

#[test]
fn security_key_is_the_second_factor_of_a_password_sign_in() {
    let _serial = serial();
    let mut env = boot("second_factor");
    password_sign_in(&mut env);

    let out = ok(env.act("enroll-security-key", Touch::Approve), &mut env);
    check!(
        env,
        out,
        flags_are(&out, UP | UV | AT),
        "enrolment flags are {}, expected UP|UV|AT",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        summary(&out, "authenticatorSelection")["authenticatorAttachment"]
            == json!("cross-platform"),
        "a security key enrolment asks for a cross-platform authenticator: {}",
        summary(&out, "authenticatorSelection")
    );
    ok(env.act("logout", Touch::Approve), &mut env);

    // The password alone is no longer enough: the RP returns a WebAuthn
    // challenge, and the key finishes the sign-in.
    let out = ok(env.act("password-login", Touch::Approve), &mut env);
    check!(
        env,
        out,
        summary(&out, "mfa_required") == json!(true),
        "the second factor was not requested"
    );
    check!(
        env,
        out,
        summary(&out, "username") == json!("admin"),
        "signed in as the wrong user"
    );
    check!(
        env,
        out,
        flags_are(&out, UP | UV),
        "second-factor flags are {}, expected UP|UV",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        device_showed(&env, "Sign in?"),
        "the device should ask for touch: {:?}",
        env.steps()
    );
}

#[test]
fn discoverable_passkey_signs_in_without_a_username() {
    let _serial = serial();
    let mut env = boot("discoverable_sign_in");
    password_sign_in(&mut env);

    let out = ok(env.act("enroll-discoverable", Touch::Approve), &mut env);
    check!(
        env,
        out,
        flags_are(&out, UP | UV | AT),
        "enrolment flags are {}, expected UP|UV|AT",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        summary(&out, "authenticatorSelection")["residentKey"] == json!("required"),
        "a discoverable enrolment requires a resident key: {}",
        summary(&out, "authenticatorSelection")
    );
    ok(env.act("logout", Touch::Approve), &mut env);

    // No username: the browser lists the site's discoverable passkeys, the
    // user picks the account in Chrome's dialog, and the RP identifies the
    // user from the assertion.
    let out = ok(
        env.act_then(
            "discoverable-login",
            Touch::Approve,
            BrowserAction::ContinueAccount,
        ),
        &mut env,
    );
    check!(
        env,
        out,
        summary(&out, "username") == json!("admin"),
        "the RP identified the wrong user"
    );
    check!(
        env,
        out,
        flags_are(&out, UP | UV),
        "sign-in flags are {}, expected UP|UV",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        summary(&out, "allowCredentials") == json!(0),
        "a sign-in without a username must not send allowCredentials"
    );
    check!(
        env,
        out,
        summary(&out, "userHandle")
            .as_str()
            .is_some_and(|handle| !handle.is_empty()),
        "the assertion carried no user handle: {}",
        summary(&out, "userHandle")
    );
    check!(
        env,
        out,
        device_showed(&env, "Sign in?"),
        "the device should ask for touch: {:?}",
        env.steps()
    );

    let out = ok(env.act("me", Touch::Approve), &mut env);
    check!(
        env,
        out,
        summary(&out, "username") == json!("admin"),
        "the session token is not valid for /user/me"
    );
}

#[test]
fn declining_on_the_device_fails_the_enrolment() {
    let _serial = serial();
    let mut env = boot("decline");
    password_sign_in(&mut env);

    // The user sets the PIN, then says no when asked to register. Chrome
    // reads the device's CTAP2_ERR_OPERATION_DENIED as "built-in UV failed"
    // and asks for a PIN instead ("PIN required"); the user gives up there.
    let out = page_error(
        env.act_then("enroll-passkey", Touch::Deny, BrowserAction::Escape),
        &mut env,
    );
    check!(
        env,
        out,
        summary(&out, "stage") == json!("create"),
        "the failure should come from navigator.credentials.create: {}",
        summary(&out, "stage")
    );
    check!(
        env,
        out,
        summary(&out, "message")
            .as_str()
            .is_some_and(|m| m.contains("NotAllowedError")),
        "declining on the device should surface as NotAllowedError, got: {}",
        summary(&out, "message")
    );
    check!(
        env,
        out,
        device_showed(&env, "Register?"),
        "the device should have asked for touch: {:?}",
        env.steps()
    );

    // Nothing was bound.
    let out = ok(env.act("list-factors", Touch::Approve), &mut env);
    let factors = summary(&out, "factors")
        .as_array()
        .cloned()
        .unwrap_or_default();
    check!(
        env,
        out,
        !factors.iter().any(|f| f["status"] == "active"),
        "a declined enrolment must not leave an active factor: {factors:?}"
    );

    // The PIN set along the way stays; the next attempt only asks for it and touch.
    let out = ok(env.act("enroll-passkey", Touch::Approve), &mut env);
    check!(
        env,
        out,
        flags_are(&out, UP | UV | AT),
        "enrolment flags are {}, expected UP|UV|AT",
        flag_names(flags(&out))
    );
    check!(
        env,
        out,
        device_showed(&env, "enter PIN") && !device_showed(&env, "new PIN"),
        "the device should reuse the PIN set before: {:?}",
        env.steps()
    );
}

#[test]
fn enrolling_the_same_device_again_is_rejected() {
    let _serial = serial();
    let mut env = boot("duplicate_enrolment");
    password_sign_in(&mut env);
    ok(env.act("enroll-passkey", Touch::Approve), &mut env);

    // The RP sends the existing credential in excludeCredentials; the device
    // answers CTAP2_ERR_CREDENTIAL_EXCLUDED without bothering the user, and
    // Chrome shows "You already registered this device" until it is closed.
    let out = page_error(
        env.act_then("enroll-passkey", Touch::Approve, BrowserAction::Escape),
        &mut env,
    );
    check!(
        env,
        out,
        summary(&out, "excludeCredentials") == json!(1),
        "the second enrolment should exclude the existing credential: {}",
        summary(&out, "excludeCredentials")
    );
    check!(
        env,
        out,
        summary(&out, "message")
            .as_str()
            .is_some_and(|m| m.contains("InvalidStateError")),
        "a credential that is already registered should surface as InvalidStateError, got: {}",
        summary(&out, "message")
    );
    check!(
        env,
        out,
        env.steps().is_empty(),
        "the device should not prompt for an excluded credential: {:?}",
        env.steps()
    );
}
