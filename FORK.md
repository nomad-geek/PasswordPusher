# Password Pusher with OpenID Connect sign-in

This fork is upstream [Password Pusher](https://github.com/pglombardo/PasswordPusher) plus one small patch: sign in with OpenID Connect. The patch sits on top of an upstream release tag, and it is applied again to each new release.

## What the fork adds

The sign-in page gets a "Sign in with SSO" button. It signs users in through an OpenID Connect provider (Authelia, Keycloak, Authentik and others), using the authorization code flow with PKCE. The email and password form stays. A setting can hide it, and `/users/sign_in?password=1` still shows it.

- Accounts match on the provider's verified `email` claim. An unverified, missing or non-ASCII email is refused.
- An existing account is used only when `disable_signups` is true or the account has confirmed its email address (`enable_user_account_emails` loads confirmation). With signups open and no confirmation, an existing account is refused.
- A new account is created only when `disable_signups` is false, the email passes `signup_email_regexp` and the first-run admin account exists. Otherwise an unknown email is refused.
- Signing in this way never sets or changes the admin flag.
- Admins and users with local two-factor authentication are signed in only when the provider reports multi-factor authentication (`mfa` in the ID token's `amr` claim). `PWP__OIDC__REQUIRE_IDP_MFA=true` requires it for everyone.
- `PWP__OIDC__ENFORCE=true` refuses password sign-in for everyone except admins and hides the form.
- The authorization code, state and tokens are filtered from request logs, and failure log lines keep only the failure type.
- OpenID Connect is off when `disable_logins` is true and in the public gateway container.

The settings are in the `oidc:` block of `config/settings.yml`, each with its `PWP__OIDC__*` environment variable.

Files the patch adds or changes:

| File | Change |
|---|---|
| `Gemfile`, `Gemfile.lock` | `omniauth`, `omniauth_openid_connect`, `omniauth-rails_csrf_protection` |
| `config/settings.yml`, `config/defaults/settings.yml` | the `oidc:` block (the two files stay identical) |
| `config/settings/test.yml` | test values for the `oidc:` block |
| `lib/pwpush/oidc.rb` | settings, validation, strategy options |
| `lib/pwpush/oidc/account_matcher.rb` | finds or creates the account |
| `config/initializers/devise_oidc.rb` | registers the strategy when enabled |
| `app/models/user.rb` | adds `:omniauthable` when enabled |
| `config/routes/users.rb` | the callbacks controller, when enabled |
| `lib/pwpush/oidc/sanitizing_logger.rb` | the logger handed to OmniAuth |
| `app/controllers/users/omniauth_callbacks_controller.rb` | the callback and failure actions |
| `app/controllers/users/sessions_controller.rb` | refuses password sign-in for non-admins when enforced |
| `app/views/devise/sessions/new.html.erb` | the button, and the setting that hides the form |
| `app/views/devise/shared/_links.html.erb` | leaves the provider out of the generic links |
| `test/lib/pwpush/oidc_test.rb`, `test/lib/pwpush/oidc/account_matcher_test.rb`, `test/lib/pwpush/oidc/sanitizing_logger_test.rb`, `test/integration/oidc_disabled_test.rb`, `test/integration/oidc_sign_in_test.rb` | tests |
| `.github/workflows/fork-image.yml` | publishes the image |
| `.test-tiers.json` | test tier definition |
| `FORK.md` | this file |

## Provider setup (Authelia example)

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: pwpush
        client_name: Password Pusher
        client_secret: '$pbkdf2-sha512$...'   # hash of the secret
        public: false
        authorization_policy: two_factor
        consent_mode: implicit
        require_pkce: true
        pkce_challenge_method: S256
        redirect_uris: ['https://pwpush.example.com/users/auth/openid_connect/callback']
        scopes: [openid, profile, email]
        response_types: [code]
        grant_types: [authorization_code]
        token_endpoint_auth_method: client_secret_basic
```

Environment for the application:

- `PWP__OIDC__ENABLED=true`
- `PWP__OIDC__ISSUER=https://auth.example.com`: exactly as the provider publishes it.
- `PWP__OIDC__CLIENT_ID=pwpush`
- `PWP__OIDC__CLIENT_SECRET`, or `PWP__OIDC__CLIENT_SECRET_FILE` naming a file that holds it
- `PWP__OVERRIDE_BASE_URL=https://pwpush.example.com`, or `PWP__OIDC__REDIRECT_URI` with the full callback URL. It must be https outside development and test.
- Optional: `PWP__OIDC__BUTTON_LABEL`, `PWP__OIDC__HIDE_PASSWORD_FORM=true`, `PWP__OIDC__ENFORCE=true`, `PWP__OIDC__REQUIRE_IDP_MFA=true`

If OpenID Connect is enabled and any required value is missing, the application does not start, and the error names the missing variables.

Notes:

- With `PWP__SECURE_COOKIES=true` the session cookie is `SameSite=Strict`. Sign-in works when the provider is on the same site as Password Pusher (for example sibling subdomains of one domain). With a provider on another site, the browser drops the session cookie on the callback and sign-in fails.
- Admins and users with local two-factor authentication need the provider to report `mfa` in `amr`.
- Removing a user at the provider does not remove them from Password Pusher. Their browser sessions, remember-me cookies and API tokens keep working until an admin deletes or locks the account in Password Pusher as well.

## Releasing

Tag the patch on the fork's release branch as `v<upstream version>-oidc.<n>`, for example `v2.20.1-oidc.1`, and push the tag. The `Fork Image (OpenID Connect)` workflow publishes `ghcr.io/nomad-geek/pwpush:<upstream version>-oidc.<n>` for `linux/amd64` and `linux/arm64`. It can also be run by hand for an existing tag. It refuses to push a version that already exists in the registry. A fix to the patch on the same upstream version increments `<n>`.

## Applying the patch to a new upstream release

The fork keeps one branch per upstream release, such as `oidc/v2.20.1`. The patch is the commits on that branch after the upstream tag. For a new release `vX.Y.Z`:

1. `git fetch upstream --tags`
2. `git switch -c oidc/vX.Y.Z vX.Y.Z`
3. `git cherry-pick vPREV..oidc/vPREV`, where `vPREV` is the previous upstream tag.
4. A `Gemfile.lock` conflict is expected whenever upstream changes gems:
   - `git checkout vX.Y.Z -- Gemfile.lock`
   - Make sure `Gemfile` still ends with the three omniauth lines. In a `Gemfile` conflict, keep upstream's lines plus the fork block at the end.
   - Run `bundle lock` without `--update`. It adds the missing gems and their checksums and leaves upstream's versions alone. Use a `ruby:<.ruby-version>` container if the local Ruby differs. Keep the `BUNDLED WITH` version upstream's.
   - `git add Gemfile Gemfile.lock && git cherry-pick --continue`
5. Other conflicts are small: `app/models/user.rb` (the `devise` call), `config/routes/users.rb` (the controllers hash), `app/controllers/users/sessions_controller.rb` (the enforce filter), `app/views/devise/sessions/new.html.erb`, `app/views/devise/shared/_links.html.erb`, and the three settings files. Keep upstream's change and apply the fork's lines again. `config/settings.yml` and `config/defaults/settings.yml` must stay identical.
6. If `bundle lock` cannot resolve the gem pins against upstream's Rails or Rack, bump a pin.
7. Build the CSS (`yarn build:css:single`) and run `bin/rails test`. Then tag and push: `git tag vX.Y.Z-oidc.1 && git push origin oidc/vX.Y.Z vX.Y.Z-oidc.1`.

## Workflows disabled on the fork

These upstream workflows are disabled in the fork's GitHub settings, not removed from the tree, so the patch applies to new releases without conflicts:

- `hatchbox-deploy.yml`
- `campfire-notify.yml`
- `release-drafter.yml`
- `docker-containers.yml`

For a new fork: `gh workflow disable <file> -R <owner>/PasswordPusher` for each. A disabled workflow stays disabled across pushes.
