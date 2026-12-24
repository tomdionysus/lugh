//
// Lugh - The Directory
//
// Copyright (C) 2026 Tom Cully <mail@tomcully.com>
// Licensed under the GNU GPLv3 - see <https://www.gnu.org/licenses/gpl-3.0.html>
//

#include "lugh/oauth/flow_routes.h"

#include <algorithm>

#include "dannan/encoding/percent.h"
#include "lugh/http/api_json.h"
#include "lugh/http/client_certificate.h"
#include "lugh/http/forms.h"
#include "lugh/scopes/scope.h"
#include "lugh/signin/html.h"

namespace lugh::oauth {

using http::RouteContext;

struct FlowRoutes::Shared {
  Parts parts;
  Expiring<Pending> pending;
  Expiring<CodeGrant> codes;
  Expiring<Pushed> pushed;

  explicit Shared(Parts given)
      : parts(std::move(given)),
        pending(*parts.time, std::chrono::minutes(15)),
        codes(*parts.time, std::chrono::seconds(60)),
        pushed(*parts.time, std::chrono::seconds(60)) {}

  std::uint64_t now() const { return parts.wall->unix_ms() / 1000; }
};

namespace {

using Shared = FlowRoutes::Shared;

constexpr Deadline kStepDeadline = std::chrono::seconds(15);
constexpr const char* kRequestUriPrefix = "urn:ietf:params:oauth:request_uri:";

bool has(const std::vector<std::string>& list, std::string_view item) { return std::find(list.begin(), list.end(), item) != list.end(); }

// A refresh token goes to an application with the grant, and only where the person allowed
// offline_access (OpenID Connect Core section 11).
bool refreshes(const apps::App& app, const CodeGrant& grant) { return (app.grants & apps::kRefreshToken) && has(grant.scopes, "offline_access"); }

std::string encoded(std::string_view text) { return dannan::encoding::percent_encode(text, dannan::encoding::PercentSet::unreserved()); }

void error_page(const RouteContext& context, const std::string& description) {
  signin::write_page(context.response, http::status::bad_request,
                     signin::page("This request cannot be completed", "<p>" + signin::escape(description) +
                                                                          "</p>\n<p class=\"muted\">Lugh will not send you back to the application that "
                                                                          "asked, because it could not tell where that is safe.</p>\n"));
  context.done();
}

// Back to the client. Where a form's answer led here, by the pages' way of leaving, since
// form-action 'self' follows a form's redirects: a consent answered, or a sign-in resumed.
void back_to_client(const RouteContext& context, const std::string& location) {
  const bool after_form = context.request->method() == http::verb::post || context.request->target().starts_with("/oauth2/authorize/resume");
  after_form ? signin::write_leaving(context.response, location) : signin::write_redirect(context.response, location);
  context.done();
}

// An error sent back to the client (RFC 6749 section 4.1.2.1, RFC 9207's iss).
void error_back(const Shared& shared, const RouteContext& context, const AuthorizationRequest& request, const std::string& error,
                const std::string& description) {
  std::vector<std::pair<std::string, std::string>> parameters{{"error", error}, {"error_description", description}};
  if (!request.state.empty()) parameters.emplace_back("state", request.state);
  parameters.emplace_back("iss", shared.parts.issuer->issuer());
  back_to_client(context, with_query(request.redirect_uri, parameters));
}

// The code, back to the client.
void issue_code(const std::shared_ptr<Shared>& shared, const RouteContext& context, const AuthorizationRequest& request, const session::Session& session) {
  CodeGrant grant{request.client_id, request.redirect_uri, request.scopes, request.code_challenge, request.nonce, session.user_id,
                  session.sid,       session.acr,          session.amr,    session.auth_time};
  // The session knows of the application before the application has anything from it.
  shared->parts.sessions->note_app(session.key, request.client_id, kStepDeadline, context.executor,
                                   [shared, context, request, grant = std::move(grant)](Outcome<> noted) mutable {
                                     if (!noted.ok()) return error_back(*shared, context, request, "server_error", "the session could not be kept");
                                     const auto code = shared->codes.put(*shared->parts.entropy, std::move(grant));
                                     std::vector<std::pair<std::string, std::string>> parameters{{"code", code}};
                                     if (!request.state.empty()) parameters.emplace_back("state", request.state);
                                     parameters.emplace_back("iss", shared->parts.issuer->issuer());
                                     back_to_client(context, with_query(request.redirect_uri, parameters));
                                   });
}

// What a scope lets the application do, for the consent page.
std::string meaning(const std::string& scope) {
  if (scope == "openid") return "Know who you are";
  if (scope == "profile") return "See your name";
  if (scope == "email") return "See your email address";
  if (scope == "groups") return "See which groups you are in";
  if (scope == "offline_access") return "Stay signed in when you are not using it";
  return "Use " + scope;
}

std::optional<session::Session> session_of(const Shared& shared, const RouteContext& context) {
  const auto handle = http::cookie(*context.request, session::Sessions::kCookie);
  return handle ? shared.parts.sessions->find(*handle) : std::nullopt;
}

// Where an authorisation request goes next: to sign in, to consent, or back with its code.
void decide(const std::shared_ptr<Shared>& shared, const RouteContext& context, Pending pending) {
  shared->parts.apps->app(pending.request.client_id, kStepDeadline, context.executor, [shared, context, pending](Outcome<std::optional<apps::App>> found) {
    const auto& request = pending.request;
    if (!found.ok()) return error_back(*shared, context, request, "server_error", "the application could not be read");
    if (!found.value || found.value->state != apps::State::enabled) return error_page(context, "This application is not allowed to sign anyone in.");
    const auto app = *found.value;

    // How sure Lugh must be: the application's least, and what this request asks for.
    auto required = authn::Assurance::pwd;
    if (const auto level = authn::assurance_from_acr(app.acr)) required = std::max(required, *level);
    if (request.acr) required = std::max(required, *request.acr);

    const auto session = session_of(*shared, context);
    const auto now = shared->now();
    const bool login_asked = request.prompt.find("login") != std::string::npos;
    // The request's max_age, else the application's (0 there: none). Two plain values rather than an
    // optional, which GCC's release build takes for maybe uninitialized.
    const bool aged = request.max_age.has_value() || app.max_age != 0;
    const std::uint64_t max_age = request.max_age.value_or(app.max_age);
    // prompt=login (OIDC Core 3.1.2.1) is met only by a sign-in after the request: in a later
    // second, since both are whole seconds and one in the same second may have come before it.
    const bool needs_sign_in =
        !session || session->acr < required || (login_asked && session->auth_time <= pending.asked_at) || (aged && now > session->auth_time + max_age);
    if (needs_sign_in) {
      if (request.prompt == "none") return error_back(*shared, context, request, "login_required", "signing in is needed");
      const auto id = shared->pending.put(*shared->parts.entropy, pending);
      // The level wanted goes with it, so the sign-in asks for what will meet it (P11, W5b).
      const auto wanted = required > authn::Assurance::pwd ? "&acr=" + encoded(std::string(authn::acr(required))) : std::string();
      signin::write_redirect(context.response, "/signin?continue=" + encoded(id) + wanted);
      return context.done();
    }

    // Who may use it: its groups' members, and nobody else.
    shared->parts.directory->groups_of(
        session->user_id, kStepDeadline, context.executor, [shared, context, pending, app, session](Outcome<std::vector<std::string>> groups) {
          const auto& asked = pending.request;
          if (!groups.ok()) return error_back(*shared, context, asked, "server_error", "your groups could not be read");
          const bool allowed = std::any_of(app.access.begin(), app.access.end(), [&](const std::string& group) { return has(groups.value, group); });
          if (!allowed) return error_back(*shared, context, asked, "access_denied", "you are not allowed to use this application");
          if (app.first_party) return issue_code(shared, context, asked, *session);

          shared->parts.consents->scopes(
              session->user_id, app.client_id, kStepDeadline, context.executor, [shared, context, pending, session](Outcome<std::vector<std::string>> given) {
                const auto& wanted = pending.request;
                if (!given.ok()) return error_back(*shared, context, wanted, "server_error", "consent could not be read");
                const bool covered = std::all_of(wanted.scopes.begin(), wanted.scopes.end(), [&](const std::string& scope) { return has(given.value, scope); });
                if (covered && wanted.prompt.find("consent") == std::string::npos) {
                  return issue_code(shared, context, wanted, *session);
                }
                if (wanted.prompt == "none") return error_back(*shared, context, wanted, "consent_required", "consent is needed");
                const auto id = shared->pending.put(*shared->parts.entropy, pending);
                signin::write_redirect(context.response, "/oauth2/consent?id=" + encoded(id));
                context.done();
              });
        });
  });
}

void authorize(const std::shared_ptr<Shared>& shared, RouteContext context) {
  auto parameters = Parameters(context.query.begin(), context.query.end());
  const auto client_id = parameters.count("client_id") ? parameters.at("client_id") : std::string();
  if (client_id.empty()) return error_page(context, "The request does not say which application it is for.");

  // A pushed request stands in for the parameters (RFC 9126 section 4).
  if (const auto uri = parameters.find("request_uri"); uri != parameters.end()) {
    if (uri->second.rfind(kRequestUriPrefix, 0) != 0) return error_page(context, "That request_uri is not one of Lugh's.");
    const auto pushed = shared->pushed.take(std::string_view(uri->second).substr(std::string_view(kRequestUriPrefix).size()));
    if (!pushed || pushed->client_id != client_id) return error_page(context, "That pushed request has expired, been used, or is another application's.");
    parameters = pushed->parameters;
  }

  shared->parts.apps->app(client_id, kStepDeadline, context.executor, [shared, context, parameters](Outcome<std::optional<apps::App>> found) {
    if (!found.ok()) return error_page(context, "The application could not be read. Try again.");
    if (!found.value) return error_page(context, "Lugh does not know this application.");
    auto checked = check_request(*found.value, parameters);
    if (const auto* error = std::get_if<RequestError>(&checked)) {
      if (!error->redirect) return error_page(context, error->description);
      AuthorizationRequest back;
      back.redirect_uri = parameters.at("redirect_uri");
      back.state = parameters.count("state") ? parameters.at("state") : std::string();
      return error_back(*shared, context, back, error->error, error->description);
    }
    decide(shared, context, Pending{std::get<AuthorizationRequest>(std::move(checked)), shared->now()});
  });
}

// The token endpoint's answers (RFC 6749 section 5).
void token_error(const RouteContext& context, http::status status, const std::string& error, const std::string& description) {
  http::write_json(context.response, status, boost::json::object{{"error", error}, {"error_description", description}});
  context.response->set(http::field::pragma, "no-cache");
  if (status == http::status::unauthorized) context.response->set(http::field::www_authenticate, "Basic realm=\"lugh\"");
  context.done();
}

void token_answer(const RouteContext& context, const Issued& issued) {
  boost::json::object body{
      {"access_token", issued.access_token}, {"token_type", issued.token_type}, {"expires_in", issued.expires_in}, {"scope", scopes::join(issued.scopes)}};
  if (issued.id_token) body["id_token"] = *issued.id_token;
  if (issued.refresh_token) body["refresh_token"] = *issued.refresh_token;
  http::write_json(context.response, http::status::ok, body);
  context.response->set(http::field::pragma, "no-cache");
  context.done();
}

void token(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto form = http::parse_form(context.body());
  if (!form) return token_error(context, http::status::bad_request, "invalid_request", "the body is a form, one value per name");
  const auto grant_type = form->count("grant_type") ? form->at("grant_type") : std::string();

  // A DPoP proof, when there is one, binds what is issued to its key (RFC 9449 section 5).
  std::optional<std::string> jkt;
  if (const auto proof = context.request->find(DpopChecker::kHeader); proof != context.request->end()) {
    const auto checked = shared->parts.dpop->check(std::string_view(proof->value()), "POST", shared->parts.issuer->issuer() + "/oauth2/token");
    if (!checked.ok()) return token_error(context, http::status::bad_request, "invalid_dpop_proof", checked.message);
    jkt = checked.value.jkt;
  }

  shared->parts.clients->authenticate(
      *context.request, *form, kStepDeadline, context.executor, [shared, context, form = *form, grant_type, jkt](Outcome<apps::App> client) {
        if (!client.ok()) {
          if (client.fault == Fault::refused) return token_error(context, http::status::unauthorized, "invalid_client", client.message);
          return token_error(context, http::status::internal_server_error, "server_error", "the client could not be checked");
        }
        const auto app = client.value;
        if (app.sender == apps::SenderConstraint::dpop && !jkt)
          return token_error(context, http::status::bad_request, "invalid_dpop_proof", "this client's tokens are bound by DPoP: send a proof");
        // What the tokens are bound to: the client's certificate (RFC 8705) for a client that
        // asked for that, otherwise a DPoP key if a proof came.
        std::optional<boost::json::object> cnf;
        if (app.sender == apps::SenderConstraint::mtls) {
          const auto certificate = http::client_certificate(*context.request);
          if (!certificate)
            return token_error(context, http::status::bad_request, "invalid_request",
                               "this client's tokens are bound to its certificate: call the mTLS endpoint");
          cnf = boost::json::object{{"x5t#S256", certificate->thumbprint}};
        } else if (jkt) {
          cnf = boost::json::object{{"jkt", *jkt}};
        }
        // What signs is settled before a code or a refresh token is spent.
        shared->parts.apps->access_signing(app, kStepDeadline, context.executor, [=](Outcome<client::SigningAlgorithm> signing) {
          if (!signing.ok()) return token_error(context, http::status::internal_server_error, "server_error", "no tokens could be made");
          const auto access = signing.value;
          const bool id_token = grant_type != "refresh_token" && grant_type != "client_credentials";
          if (!shared->parts.issuer->signs(app, access) || (id_token && !shared->parts.issuer->signs(app, app.signing)))
            return token_error(context, http::status::internal_server_error, "server_error",
                               "this directory does not sign what the application's verifier reads");
          const auto value_of = [&](const char* name) { return form.count(name) ? form.at(name) : std::string(); };

          if (grant_type == "authorization_code") {
            if (!(app.grants & apps::kAuthorizationCode))
              return token_error(context, http::status::bad_request, "unauthorized_client", "not this client's grant");
            const auto grant = shared->codes.take(value_of("code"));
            if (!grant || grant->client_id != app.client_id) return token_error(context, http::status::bad_request, "invalid_grant", "the code is not good");
            if (value_of("redirect_uri") != grant->redirect_uri)
              return token_error(context, http::status::bad_request, "invalid_grant", "redirect_uri is not the one the code was given to");
            if (!pkce_ok(value_of("code_verifier"), grant->code_challenge))
              return token_error(context, http::status::bad_request, "invalid_grant", "the code_verifier does not match");
            return shared->parts.issuer->for_person(
                app, access, *grant, kStepDeadline, context.executor,
                [shared, context, app, grant = *grant, jkt, cnf](Outcome<Issued> issued) {
                  if (issued.fault == Fault::refused) return token_error(context, http::status::bad_request, "invalid_grant", issued.message);
                  if (!issued.ok()) return token_error(context, http::status::internal_server_error, "server_error", "no tokens could be made");
                  if (!refreshes(app, grant)) return token_answer(context, issued.value);
                  shared->parts.refresh->issue(app, grant, issued.value.scopes, jkt.value_or(""), kStepDeadline, context.executor,
                                               [context, issued = issued.value](Outcome<std::string> refresh) mutable {
                                                 if (!refresh.ok())
                                                   return token_error(context, http::status::internal_server_error, "server_error",
                                                                      "no refresh token could be made");
                                                 issued.refresh_token = refresh.value;
                                                 token_answer(context, issued);
                                               });
                },
                true, cnf);
          }
          if (grant_type == "refresh_token") {
            if (!(app.grants & apps::kRefreshToken)) return token_error(context, http::status::bad_request, "unauthorized_client", "not this client's grant");
            const auto asked = scopes::split(value_of("scope"));
            if (!asked) return token_error(context, http::status::bad_request, "invalid_scope", "scope is a space-separated list of scopes");
            return shared->parts.refresh->rotate(
                value_of("refresh_token"), app.client_id, jkt, kStepDeadline, context.executor,
                [shared, context, app, access, asked = *asked, cnf](Outcome<RefreshTokens::Rotated> rotated) {
                  if (rotated.fault == Fault::refused) return token_error(context, http::status::bad_request, "invalid_grant", rotated.message);
                  if (rotated.fault == Fault::invalid) return token_error(context, http::status::bad_request, "invalid_dpop_proof", rotated.message);
                  if (!rotated.ok()) return token_error(context, http::status::internal_server_error, "server_error", "the refresh token could not be read");
                  const auto& family = rotated.value.family;
                  // A refresh may narrow what it asks for, never widen it.
                  for (const auto& scope : asked) {
                    if (!has(family.scopes, scope))
                      return token_error(context, http::status::bad_request, "invalid_scope", "this grant does not hold " + scope);
                  }
                  CodeGrant grant{family.client_id, {}, asked.empty() ? family.scopes : asked, {}, {}, family.user_id, family.sid, family.acr, family.amr,
                                  family.auth_time};
                  shared->parts.issuer->for_person(
                      app, access, grant, kStepDeadline, context.executor,
                      [context, token = rotated.value.token](Outcome<Issued> issued) {
                        if (issued.fault == Fault::refused) return token_error(context, http::status::bad_request, "invalid_grant", issued.message);
                        if (!issued.ok()) return token_error(context, http::status::internal_server_error, "server_error", "no tokens could be made");
                        auto answer = issued.value;
                        answer.refresh_token = token;
                        token_answer(context, answer);
                      },
                      false, cnf);
                });
          }
          if (grant_type == "urn:ietf:params:oauth:grant-type:device_code") {
            if (!(app.grants & apps::kDeviceCode)) return token_error(context, http::status::bad_request, "unauthorized_client", "not this client's grant");
            auto polled = shared->parts.devices->poll(value_of("device_code"), app.client_id);
            switch (polled.state) {
              case DeviceGrants::Poll::pending:
                return token_error(context, http::status::bad_request, "authorization_pending", "the user has not answered yet");
              case DeviceGrants::Poll::slow_down:
                return token_error(context, http::status::bad_request, "slow_down", "poll less often");
              case DeviceGrants::Poll::denied:
                return token_error(context, http::status::bad_request, "access_denied", "the user did not allow it");
              case DeviceGrants::Poll::expired:
                return token_error(context, http::status::bad_request, "expired_token", "the code expired before the user answered");
              case DeviceGrants::Poll::unknown:
                return token_error(context, http::status::bad_request, "invalid_grant", "the device code is not good");
              case DeviceGrants::Poll::approved:
                break;
            }
            return shared->parts.issuer->for_person(
                app, access, *polled.grant, kStepDeadline, context.executor,
                [shared, context, app, grant = *polled.grant, jkt](Outcome<Issued> issued) {
                  if (issued.fault == Fault::refused) return token_error(context, http::status::bad_request, "invalid_grant", issued.message);
                  if (!issued.ok()) return token_error(context, http::status::internal_server_error, "server_error", "no tokens could be made");
                  if (!refreshes(app, grant)) return token_answer(context, issued.value);
                  shared->parts.refresh->issue(app, grant, issued.value.scopes, jkt.value_or(""), kStepDeadline, context.executor,
                                               [context, issued = issued.value](Outcome<std::string> refresh) mutable {
                                                 if (!refresh.ok())
                                                   return token_error(context, http::status::internal_server_error, "server_error",
                                                                      "no refresh token could be made");
                                                 issued.refresh_token = refresh.value;
                                                 token_answer(context, issued);
                                               });
                },
                true, cnf);
          }
          if (grant_type == "client_credentials") {
            if (!(app.grants & apps::kClientCredentials) || app.auth == apps::ClientAuth::none)
              return token_error(context, http::status::bad_request, "unauthorized_client", "not this client's grant");
            const auto asked = scopes::split(value_of("scope"));
            if (!asked) return token_error(context, http::status::bad_request, "invalid_scope", "scope is a space-separated list of scopes");
            const auto issued = shared->parts.issuer->for_client(app, access, *asked, cnf);
            if (issued.fault == Fault::invalid) return token_error(context, http::status::bad_request, "invalid_scope", issued.message);
            if (!issued.ok()) return token_error(context, http::status::internal_server_error, "server_error", "no token could be made");
            return token_answer(context, issued.value);
          }
          token_error(context, http::status::bad_request, "unsupported_grant_type",
                      "grant_type is authorization_code, refresh_token, the device code or client_credentials");
        });
      });
}

// RFC 7009: the client's own token stopped; anything else changes nothing, and every answer
// is 200 so it says nothing about the token.
void revoke(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto form = http::parse_form(context.body());
  if (!form) return token_error(context, http::status::bad_request, "invalid_request", "the body is a form, one value per name");
  shared->parts.clients->authenticate(*context.request, *form, kStepDeadline, context.executor, [shared, context, form = *form](Outcome<apps::App> client) {
    if (!client.ok()) {
      if (client.fault == Fault::refused) return token_error(context, http::status::unauthorized, "invalid_client", client.message);
      return token_error(context, http::status::internal_server_error, "server_error", "the client could not be checked");
    }
    const auto token = form.count("token") ? form.at("token") : std::string();
    const auto ok = [context] {
      context.response->result(http::status::ok);
      context.response->set(http::field::cache_control, "no-store");
      context.done();
    };
    if (token.rfind(RefreshTokens::kPrefix, 0) == 0) {
      return shared->parts.refresh->revoke(audit::Actor{client.value.client_id, context.remote}, token, client.value.client_id, kStepDeadline, context.executor,
                                           [ok](Outcome<>) { ok(); });
    }
    if (const auto bearer = shared->parts.issuer->verify(token, std::nullopt); bearer && bearer->client_id == client.value.client_id) {
      shared->parts.issuer->revoke_access(*bearer);
    }
    ok();
  });
}

// RFC 7662: whether a token is active, for an api it was issued to (an access token whose
// audiences include the api's prefix) or for the client that holds it.
void introspect(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto form = http::parse_form(context.body());
  if (!form) return token_error(context, http::status::bad_request, "invalid_request", "the body is a form, one value per name");
  shared->parts.clients->authenticate(*context.request, *form, kStepDeadline, context.executor, [shared, context, form = *form](Outcome<apps::App> client) {
    if (!client.ok()) {
      if (client.fault == Fault::refused) return token_error(context, http::status::unauthorized, "invalid_client", client.message);
      return token_error(context, http::status::internal_server_error, "server_error", "the client could not be checked");
    }
    if (client.value.auth == apps::ClientAuth::none)
      return token_error(context, http::status::unauthorized, "invalid_client", "a public client cannot introspect");
    const auto token = form.count("token") ? form.at("token") : std::string();
    const auto inactive = [context] {
      http::write_json(context.response, http::status::ok, boost::json::object{{"active", false}});
      context.done();
    };
    if (token.rfind(RefreshTokens::kPrefix, 0) == 0) {
      return shared->parts.refresh->inspect(token, client.value.client_id, kStepDeadline, context.executor,
                                            [shared, context, inactive](Outcome<std::optional<Family>> family) {
                                              if (!family.ok() || !family.value) return inactive();
                                              http::write_json(context.response, http::status::ok,
                                                               boost::json::object{{"active", true},
                                                                                   {"token_type", "refresh_token"},
                                                                                   {"scope", scopes::join(family.value->scopes)},
                                                                                   {"client_id", family.value->client_id},
                                                                                   {"sub", family.value->user_id},
                                                                                   {"iss", shared->parts.issuer->issuer()},
                                                                                   {"iat", family.value->created},
                                                                                   {"exp", family.value->created + family.value->absolute_seconds}});
                                              context.done();
                                            });
    }
    const auto bearer = shared->parts.issuer->verify(token, std::nullopt);
    if (!bearer) return inactive();
    bool entitled = bearer->client_id == client.value.client_id;
    if (const auto aud = bearer->claims.if_contains("aud"); !entitled && aud && aud->is_array() && !client.value.prefix.empty()) {
      for (const auto& one : aud->as_array()) entitled = entitled || (one.is_string() && one.as_string() == client.value.prefix);
    }
    if (!entitled) return inactive();
    auto body = bearer->claims;
    body["active"] = true;
    body["token_type"] = "Bearer";
    http::write_json(context.response, http::status::ok, body);
    context.done();
  });
}

// RFC 8628 section 3.1: a device's request, answered with the codes and where its user goes.
void device(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto form = http::parse_form(context.body());
  if (!form) return token_error(context, http::status::bad_request, "invalid_request", "the body is a form, one value per name");
  shared->parts.clients->authenticate(*context.request, *form, kStepDeadline, context.executor, [shared, context, form = *form](Outcome<apps::App> client) {
    if (!client.ok()) {
      if (client.fault == Fault::refused) return token_error(context, http::status::unauthorized, "invalid_client", client.message);
      return token_error(context, http::status::internal_server_error, "server_error", "the client could not be checked");
    }
    const auto& app = client.value;
    if (!(app.grants & apps::kDeviceCode)) return token_error(context, http::status::bad_request, "unauthorized_client", "not this client's grant");
    const auto asked = scopes::split(form.count("scope") ? form.at("scope") : "");
    if (!asked) return token_error(context, http::status::bad_request, "invalid_scope", "scope is a space-separated list of scopes");
    for (const auto& scope : *asked) {
      if (!has(app.scopes, scope)) return token_error(context, http::status::bad_request, "invalid_scope", "this application may not ask for " + scope);
    }
    const auto started = shared->parts.devices->start(app.client_id, scopes::united(*asked));
    const auto where = shared->parts.issuer->issuer() + "/signin/device";
    http::write_json(context.response, http::status::ok,
                     boost::json::object{{"device_code", started.device_code},
                                         {"user_code", started.user_code},
                                         {"verification_uri", where},
                                         {"verification_uri_complete", where + "?user_code=" + started.user_code},
                                         {"expires_in", DeviceGrants::kLifetime.count()},
                                         {"interval", DeviceGrants::kInterval.count()}});
    context.response->set(http::field::pragma, "no-cache");
    context.done();
  });
}

std::string device_entry_page(const std::string& warning) {
  return signin::page("Connect a device", (warning.empty() ? std::string() : "<p class=\"notice\" role=\"alert\">" + signin::escape(warning) + "</p>\n") +
                                              "<p>Type the code your device shows.</p>\n"
                                              "<form method=\"get\" action=\"/signin/device\">\n"
                                              "<label for=\"user_code\">Code</label>\n"
                                              "<input id=\"user_code\" name=\"user_code\" type=\"text\" autocomplete=\"off\" autocapitalize=\"characters\" "
                                              "spellcheck=\"false\" required>\n"
                                              "<button type=\"submit\">Continue</button>\n</form>\n");
}

std::string device_approval_page(const apps::App& app, const std::vector<std::string>& scopes, const std::string& code, const std::string& csrf) {
  std::string list;
  for (const auto& scope : scopes) list += "<li>" + signin::escape(meaning(scope)) + "</li>\n";
  const auto hidden = "<input type=\"hidden\" name=\"csrf\" value=\"" + signin::escape(csrf) + "\">\n<input type=\"hidden\" name=\"user_code\" value=\"" +
                      signin::escape(code) + "\">\n";
  return signin::page("Connect " + app.name + "?",
                      "<p>Your device showing <strong class=\"secret\">" + signin::escape(code) + "</strong> asks to sign in to <strong>" +
                          signin::escape(app.name) + "</strong> as you, and to:</p>\n<ul>\n" + list +
                          "</ul>\n<p class=\"muted\">Only allow it if you are setting up that device now.</p>\n" +
                          "<form method=\"post\" action=\"/signin/device\">\n" + hidden +
                          "<input type=\"hidden\" name=\"decision\" value=\"allow\">\n<button type=\"submit\">Allow</button>\n</form>\n"
                          "<form class=\"alternative\" method=\"post\" action=\"/signin/device\">\n" +
                          hidden + "<input type=\"hidden\" name=\"decision\" value=\"deny\">\n<button type=\"submit\">Deny</button>\n</form>\n");
}

void device_page(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto typed = context.query.count("user_code") ? context.query.at("user_code") : std::string();
  const auto code = DeviceGrants::normal(typed);
  const auto session = session_of(*shared, context);
  if (!session) {
    // Back here once signed in, with the code carried.
    signin::write_redirect(context.response, "/signin?continue=device-" + code.value_or(""));
    return context.done();
  }
  if (typed.empty()) {
    signin::write_page(context.response, http::status::ok, device_entry_page(""));
    return context.done();
  }
  const auto waiting = code ? shared->parts.devices->find(*code) : std::nullopt;
  if (!waiting) {
    signin::write_page(context.response, http::status::ok, device_entry_page("That code is not one waiting. Check it on your device."));
    return context.done();
  }
  shared->parts.apps->app(waiting->client_id, kStepDeadline, context.executor,
                          [shared, context, waiting, code, session](Outcome<std::optional<apps::App>> app) {
                            if (!app.ok() || !app.value) return error_page(context, "The application could not be read.");
                            const auto shown = code->substr(0, 4) + "-" + code->substr(4);
                            signin::write_page(context.response, http::status::ok,
                                               device_approval_page(*app.value, waiting->scopes, shown, shared->parts.sessions->csrf_token(*session)));
                            context.done();
                          });
}

void device_answer(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto form = http::parse_form(context.body());
  const auto session = session_of(*shared, context);
  if (!form || !session || !shared->parts.sessions->csrf_ok(*session, form->count("csrf") ? form->at("csrf") : ""))
    return error_page(context, "That answer did not come from Lugh's own page.");
  const auto code = form->count("user_code") ? form->at("user_code") : std::string();
  const auto done_page = [context](const std::string& title, const std::string& text) {
    signin::write_page(context.response, http::status::ok, signin::page(title, "<p>" + signin::escape(text) + "</p>\n"));
    context.done();
  };
  if (!form->count("decision") || form->at("decision") != "allow") {
    shared->parts.devices->deny(code);
    return done_page("Not connected", "The device was not allowed. You can close this page.");
  }
  const auto waiting = shared->parts.devices->find(code);
  if (!waiting) return done_page("Not connected", "That code is no longer waiting. Start again on your device.");
  shared->parts.apps->app(
      waiting->client_id, kStepDeadline, context.executor, [shared, context, session, code, done_page](Outcome<std::optional<apps::App>> app) {
        if (!app.ok() || !app.value) return error_page(context, "The application could not be read.");
        const auto required = authn::assurance_from_acr(app.value->acr).value_or(authn::Assurance::pwd);
        if (session->acr < required) return done_page("Not connected", "This application needs a stronger sign-in than this one.");
        shared->parts.directory->groups_of(
            session->user_id, kStepDeadline, context.executor,
            [shared, context, session, code, app = *app.value, done_page](Outcome<std::vector<std::string>> groups) {
              if (!groups.ok()) return error_page(context, "Your groups could not be read.");
              const bool allowed = std::any_of(app.access.begin(), app.access.end(), [&](const std::string& group) { return has(groups.value, group); });
              if (!allowed) {
                shared->parts.devices->deny(code);
                return done_page("Not connected", "You are not allowed to use this application.");
              }
              CodeGrant grant;
              grant.user_id = session->user_id;
              grant.sid = session->sid;
              grant.acr = session->acr;
              grant.amr = session->amr;
              grant.auth_time = session->auth_time;
              shared->parts.sessions->note_app(session->key, app.client_id, kStepDeadline, context.executor, [shared, code, grant, done_page](Outcome<> noted) {
                if (!noted.ok() || !shared->parts.devices->approve(code, grant)) return done_page("Not connected", "That code is no longer waiting.");
                done_page("Connected", "Your device is signed in. You can close this page.");
              });
            });
      });
}

void par(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto form = http::parse_form(context.body());
  if (!form) return token_error(context, http::status::bad_request, "invalid_request", "the body is a form, one value per name");
  if (form->count("request_uri")) return token_error(context, http::status::bad_request, "invalid_request", "a pushed request has no request_uri");
  shared->parts.clients->authenticate(*context.request, *form, kStepDeadline, context.executor, [shared, context, form = *form](Outcome<apps::App> client) {
    if (!client.ok()) {
      if (client.fault == Fault::refused) return token_error(context, http::status::unauthorized, "invalid_client", client.message);
      return token_error(context, http::status::internal_server_error, "server_error", "the client could not be checked");
    }
    Parameters parameters;
    for (const auto& [name, value] : form) {
      if (name != "client_assertion" && name != "client_assertion_type") parameters.emplace(name, value);
    }
    parameters["client_id"] = client.value.client_id;
    auto checked = check_request(client.value, parameters);
    if (const auto* error = std::get_if<RequestError>(&checked)) return token_error(context, http::status::bad_request, error->error, error->description);
    const auto handle = shared->pushed.put(*shared->parts.entropy, Pushed{client.value.client_id, parameters});
    http::write_json(context.response, http::status::created,
                     boost::json::object{{"request_uri", std::string(kRequestUriPrefix) + handle}, {"expires_in", shared->pushed.lifetime().count()}});
    context.done();
  });
}

void userinfo(const std::shared_ptr<Shared>& shared, RouteContext context) {
  const auto refuse = [&context](const char* error, const char* description) {
    context.response->set(http::field::www_authenticate, std::string("Bearer realm=\"lugh\", error=\"") + error + "\"");
    http::write_error(context.response, http::status::unauthorized, error, description);
    context.done();
  };
  const auto bearer = presented_token(*shared->parts.issuer, *shared->parts.dpop, *context.request, shared->parts.issuer->issuer(), std::nullopt);
  if (!bearer || bearer->service || !has(bearer->scopes, "openid")) return refuse("invalid_token", "this token does not open userinfo");
  shared->parts.apps->app(bearer->client_id, kStepDeadline, context.executor, [shared, context, bearer](Outcome<std::optional<apps::App>> app) {
    if (!app.ok())
      return http::write_error(context.response, http::status::internal_server_error, "failed", "the request could not be completed"), context.done();
    shared->parts.issuer->person_claims(
        bearer->subject, bearer->scopes, app.value, kStepDeadline, context.executor, [context](Outcome<boost::json::object> claims) {
          if (claims.fault == Fault::refused) {
            http::write_error(context.response, http::status::unauthorized, "invalid_token", "this token's user cannot have claims");
            return context.done();
          }
          if (!claims.ok()) {
            http::write_error(context.response, http::status::internal_server_error, "failed", "the request could not be completed");
            return context.done();
          }
          http::write_json(context.response, http::status::ok, claims.value);
          context.done();
        });
  });
}

std::string consent_page(const apps::App& app, const AuthorizationRequest& request, const std::string& id, const std::string& csrf) {
  std::string list;
  for (const auto& scope : request.scopes) list += "<li>" + signin::escape(meaning(scope)) + "</li>\n";
  const auto hidden = "<input type=\"hidden\" name=\"csrf\" value=\"" + signin::escape(csrf) + "\">\n<input type=\"hidden\" name=\"id\" value=\"" +
                      signin::escape(id) + "\">\n";
  return signin::page("Allow " + app.name + "?",
                      "<p><strong>" + signin::escape(app.name) + "</strong> asks to:</p>\n<ul>\n" + list + "</ul>\n" +
                          "<form method=\"post\" action=\"/oauth2/consent\">\n" + hidden +
                          "<input type=\"hidden\" name=\"decision\" value=\"allow\">\n<button type=\"submit\">Allow</button>\n</form>\n"
                          "<form class=\"alternative\" method=\"post\" action=\"/oauth2/consent\">\n" +
                          hidden + "<input type=\"hidden\" name=\"decision\" value=\"deny\">\n<button type=\"submit\">Deny</button>\n</form>\n");
}

}  // namespace

FlowRoutes::FlowRoutes(Parts parts) : _shared(std::make_shared<Shared>(std::move(parts))) {}

void FlowRoutes::register_routes(http::Router& router) {
  using http::verb;
  const auto shared = _shared;
  router.add_open(verb::get, "/oauth2/authorize", [shared](RouteContext context) { authorize(shared, std::move(context)); });
  router.add_open(verb::get, "/oauth2/authorize/resume", [shared](RouteContext context) {
    const auto id = context.query.count("id") ? context.query.at("id") : std::string();
    auto pending = shared->pending.take(id);
    if (!pending) return error_page(context, "That sign-in took too long, or was already used. Go back to the application and start again.");
    decide(shared, context, std::move(*pending));
  });
  router.add_open(verb::get, "/oauth2/consent", [shared](RouteContext context) {
    const auto id = context.query.count("id") ? context.query.at("id") : std::string();
    const auto session = session_of(*shared, context);
    const auto pending = shared->pending.peek(id);
    if (!session || !pending) return error_page(context, "That request took too long, or was already answered. Go back to the application and start again.");
    shared->parts.apps->app(
        pending->request.client_id, kStepDeadline, context.executor, [shared, context, pending, id, session](Outcome<std::optional<apps::App>> app) {
          if (!app.ok() || !app.value) return error_page(context, "The application could not be read.");
          signin::write_page(context.response, http::status::ok, consent_page(*app.value, pending->request, id, shared->parts.sessions->csrf_token(*session)));
          context.done();
        });
  });
  router.add_open(verb::post, "/oauth2/consent", [shared](RouteContext context) {
    const auto form = http::parse_form(context.body());
    const auto session = session_of(*shared, context);
    if (!form || !session || !shared->parts.sessions->csrf_ok(*session, form->count("csrf") ? form->at("csrf") : ""))
      return error_page(context, "That answer did not come from Lugh's own page.");
    auto pending = shared->pending.take(form->count("id") ? form->at("id") : "");
    if (!pending) return error_page(context, "That request took too long, or was already answered. Go back to the application and start again.");
    if (!form->count("decision") || form->at("decision") != "allow")
      return error_back(*shared, context, pending->request, "access_denied", "the user did not allow it");
    shared->parts.consents->grant(audit::Actor{session->user_id, context.remote}, session->user_id, pending->request.client_id, pending->request.scopes,
                                  kStepDeadline, context.executor, [shared, context, pending, session](Outcome<> granted) {
                                    if (!granted.ok()) return error_back(*shared, context, pending->request, "server_error", "consent could not be kept");
                                    issue_code(shared, context, pending->request, *session);
                                  });
  });
  router.add_open(verb::post, "/oauth2/par", [shared](RouteContext context) { par(shared, std::move(context)); });
  router.add_open(verb::post, "/oauth2/device", [shared](RouteContext context) { device(shared, std::move(context)); });
  router.add_open(verb::get, "/signin/device", [shared](RouteContext context) { device_page(shared, std::move(context)); });
  router.add_open(verb::post, "/signin/device", [shared](RouteContext context) { device_answer(shared, std::move(context)); });
  router.add_open(verb::post, "/oauth2/token", [shared](RouteContext context) { token(shared, std::move(context)); });
  router.add_open(verb::post, "/oauth2/revoke", [shared](RouteContext context) { revoke(shared, std::move(context)); });
  router.add_open(verb::post, "/oauth2/introspect", [shared](RouteContext context) { introspect(shared, std::move(context)); });
  router.add_open(verb::get, "/oauth2/userinfo", [shared](RouteContext context) { userinfo(shared, std::move(context)); });
  router.add_open(verb::post, "/oauth2/userinfo", [shared](RouteContext context) { userinfo(shared, std::move(context)); });
}

}  // namespace lugh::oauth
