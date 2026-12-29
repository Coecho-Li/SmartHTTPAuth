// SPDX-License-Identifier: GPL-3.0-or-later
#include "i18n.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef __linux__
#include <climits>
#include <unistd.h>
#endif

#ifndef SHA_PO_DIR
#define SHA_PO_DIR ""
#endif

#ifndef SHA_INSTALL_PO_DIR
#define SHA_INSTALL_PO_DIR ""
#endif

namespace sha::i18n {
namespace {

struct Entry {
    const char* key;
    const char* en;
};

// Source string table: stable message key -> English source text (msgid).
// Translations live in po/<lang>.po and are maintained through Weblate.
// After changing this table run: python3 scripts/i18n_extract.py --write-pot
const Entry kEntries[] = {
    {"common.back", "Back"},
    {"common.logout", "Sign out"},
    {"common.too_many_attempts", "Too many attempts, try again later."},
    {"login.title", "Sign in - {}"},
    {"login.username", "Username"},
    {"login.password", "Password"},
    {"login.remember", "Remember me (30 days)"},
    {"login.submit", "Sign in"},
    {"login.forgot", "Forgot password?"},
    {"login.error.rate_limited", "Too many attempts, try again later."},
    {"login.error.disabled", "This account has been disabled."},
    {"login.error.invalid", "Wrong username or password."},
    {"login.webauthn.unsupported", "This browser does not support passkeys."},
    {"login.webauthn.failed", "The operation was cancelled or failed: "},
    {"csrf.title", "Request rejected"},
    {"csrf.error", "This form has expired or came from another site. Please go back and try again."},
    {"stepup.error.invalid", "Incorrect code."},
    {"stepup.error.replayed", "This code has already been used. Wait for the next code."},
    {"stepup.error.not_configured", "This verification method is not enabled for this site."},
    {"stepup.error.internal", "Internal server error."},
    {"reset.page_title", "Reset password - {}"},
    {"reset.forgot.hint", "Enter your username or verified e-mail address and we will send a one-time reset link."},
    {"reset.identifier_label", "Username or e-mail"},
    {"reset.send_link", "Send link"},
    {"reset.sent", "If the account exists, a reset link has been sent."},
    {"reset.rate_limited", "Too many requests, try again later."},
    {"reset.not_configured", "E-mail reset is not available on this site."},
    {"reset.send_failed", "Could not send the message, try again."},
    {"reset.send_again", "Send again"},
    {"reset.invalid_link", "This link is invalid or has expired."},
    {"reset.request_new", "Request a new link."},
    {"reset.new_password", "New password"},
    {"reset.confirm_password", "Confirm password"},
    {"reset.update_password", "Update password"},
    {"reset.password_mismatch", "The passwords do not match."},
    {"reset.password_updated", "Password updated and other sessions were revoked. Please sign in again."},
    {"reset.too_short", "The password is too short."},
    {"mfa.title", "Two-factor authentication - {}"},
    {"mfa.heading", "{} · Two-factor authentication"},
    {"mfa.totp.heading", "Authenticator code"},
    {"mfa.totp.label", "6-digit code"},
    {"mfa.verify", "Verify"},
    {"mfa.password", "Password"},
    {"mfa.totp.enroll.heading", "Bind authenticator"},
    {"mfa.totp.enroll.hint", "Enter your password to begin."},
    {"mfa.totp.enroll.submit", "Start binding"},
    {"mfa.totp.pending.heading", "Add the secret to your authenticator"},
    {"mfa.totp.pending.secret_hint", "Enter the secret manually:"},
    {"mfa.totp.pending.uri_hint", "Or use the link:"},
    {"mfa.totp.pending.label", "6-digit code shown by the authenticator"},
    {"mfa.totp.pending.submit", "Confirm binding"},
    {"mfa.recovery.heading", "Use a recovery code"},
    {"mfa.recovery.left", "{} left."},
    {"mfa.recovery.label", "Recovery code"},
    {"mfa.recovery.new.heading", "Generate recovery codes"},
    {"mfa.recovery.new.hint", "Enter your password to generate 10 one-time recovery codes."},
    {"mfa.generate", "Generate"},
    {"mfa.recovery.codes.heading", "New recovery codes"},
    {"mfa.recovery.codes.hint", "Save them now; each code can be used once."},
    {"mfa.email.heading", "E-mail code"},
    {"mfa.email.no_mailbox", "This account has no e-mail address; contact the administrator."},
    {"mfa.email.sent_hint", "The code will be sent to {} and is valid for 10 minutes."},
    {"mfa.email.send", "Send code"},
    {"mfa.email.label", "6-digit code from the e-mail"},
    {"mfa.webauthn.heading", "Passkeys"},
    {"mfa.webauthn.follow_hint", "Complete the passkey operation in your browser."},
    {"mfa.webauthn.waiting", "Waiting for passkey…"},
    {"mfa.webauthn.bound_count", "{} passkey(s) are bound to this domain."},
    {"mfa.webauthn.verify", "Verify with a passkey"},
    {"mfa.webauthn.enroll_hint", "Enter your password to bind a passkey for future two-factor authentication."},
    {"mfa.webauthn.label", "Name (optional)"},
    {"mfa.webauthn.placeholder", "e.g. laptop fingerprint"},
    {"mfa.webauthn.enroll_submit", "Bind passkey"},
    {"mfa.oauth.heading", "Third-party accounts"},
    {"mfa.oauth.hint", "Bind a third-party account to use it as a second factor."},
    {"mfa.oauth.bind", "Bind {}"},
    {"mfa.no_methods", "No second-factor method is available for this site; contact the administrator."},
    {"mfa.notice.step_up_higher", "Verification succeeded, but the target path requires a higher verification level."},
    {"mfa.notice.email_sent", "A code has been sent to {}."},
    {"mfa.error.email_cooldown", "A code was sent recently; check your inbox or try again later."},
    {"mfa.error.email_rate_limited", "Too many messages, try again later."},
    {"mfa.error.email_not_configured", "E-mail codes are not enabled for this site."},
    {"mfa.error.email_send_failed", "Could not send the code; contact the administrator."},
    {"mfa.error.totp_rebind_step_up", "An authenticator is already bound; complete verification with the existing authenticator before binding again."},
    {"mfa.error.enroll_begin_failed", "Could not start binding."},
    {"mfa.notice.totp_bound", "Authenticator bound."},
    {"mfa.error.webauthn_no_credentials", "No passkey is bound to this domain; bind one first."},
    {"mfa.error.webauthn_begin_assert_failed", "Could not start passkey verification."},
    {"mfa.error.webauthn_assert_failed", "Passkey verification failed, please try again."},
    {"manage.title", "Account management - {}"},
    {"manage.heading", "{} · Account management"},
    {"manage.score", "{} · Current score {}"},
    {"manage.change_password.heading", "Change password"},
    {"manage.old_password", "Current password"},
    {"manage.new_password", "New password"},
    {"manage.confirm_password", "Confirm new password"},
    {"manage.logout_others", "Sign out other devices (unchecked by default)"},
    {"manage.update_password", "Update password"},
    {"manage.unbind_totp.heading", "Unbind authenticator"},
    {"manage.unbind_totp.hint", "After unbinding you must bind it again to use TOTP."},
    {"manage.unbind_totp.submit", "Unbind TOTP"},
    {"manage.recovery.heading", "Recovery codes"},
    {"manage.recovery.left", "{} left. Regenerating invalidates all old recovery codes."},
    {"manage.recovery.regenerate", "Regenerate recovery codes"},
    {"manage.webauthn.heading", "Passkeys"},
    {"manage.webauthn.follow_hint", "Complete the passkey binding in your browser."},
    {"manage.webauthn.placeholder", "e.g. phone"},
    {"manage.webauthn.enroll_submit", "Bind new passkey"},
    {"manage.bound_at", "Bound at {}"},
    {"manage.last_used", "Last used {}"},
    {"manage.remove_passkey", "Remove this passkey"},
    {"manage.oauth.hint", "Bind a third-party account to use it as a second factor when signing in."},
    {"manage.oauth.auto_linked", "Automatically linked"},
    {"manage.oauth.unlink", "Unlink {}"},
    {"manage.back", "Back"},
    {"manage.error.password_mismatch", "The new passwords do not match."},
    {"manage.notice.password_updated", "Password updated."},
    {"manage.notice.password_updated_revoked", "Password updated and signed out of {} other device(s)."},
    {"manage.error.old_password", "Current password is incorrect."},
    {"manage.error.new_password_too_short", "The new password is too short."},
    {"manage.error.update_password_failed", "Could not update the password."},
    {"manage.notice.totp_unbound", "Authenticator unbound."},
    {"manage.error.password_wrong", "Incorrect password."},
    {"manage.error.unbind_totp_failed", "Could not unbind the authenticator."},
    {"manage.notice.recovery_regenerated", "New recovery codes generated; all old recovery codes are invalid."},
    {"manage.error.regenerate_recovery_failed", "Could not generate recovery codes."},
    {"manage.notice.oauth_unlinked", "Third-party account unlinked."},
    {"manage.error.oauth_not_found", "Incorrect password or the link does not exist."},
    {"manage.error.unlink_oauth_failed", "Could not unlink the third-party account."},
    {"manage.error.step_up_required", "Another factor is already bound; complete verification with an existing factor before adding a passkey."},
    {"manage.error.webauthn_begin_failed", "Could not start binding the passkey."},
    {"manage.notice.webauthn_bound", "Passkey bound."},
    {"manage.error.webauthn_bind_failed", "Passkey binding failed, please try again."},
    {"manage.notice.webauthn_removed", "Passkey removed."},
    {"manage.error.webauthn_not_found", "Incorrect password or the passkey does not exist."},
    {"manage.error.webauthn_remove_failed", "Could not remove the passkey."},
    {"manage.error.unknown_action", "Unknown action."},
    {"logout.page_title", "Sign out"},
    {"logout.confirm", "Are you sure you want to sign out of {}?"},
    {"logout.ticket_hint", "Ticket mode: signing out only clears this browser; tickets on other devices stay valid until they expire."},
    {"admin.header", "SmartHTTPAuth Admin"},
    {"admin.nav.overview", "Overview"},
    {"admin.nav.sessions", "Sessions"},
    {"admin.nav.users", "Users"},
    {"admin.nav.audit", "Audit"},
    {"admin.nav.config", "Config"},
    {"admin.error.title", "Error"},
    {"admin.error.request_failed", "Request failed."},
    {"admin.dashboard.heading", "Overview"},
    {"admin.dashboard.config_file", "Config file"},
    {"admin.dashboard.sites_dir", "Sites directory"},
    {"admin.dashboard.data_dir", "Data directory"},
    {"admin.dashboard.auth_listen", "Auth listener"},
    {"admin.dashboard.active_sessions", "Active sessions"},
    {"admin.dashboard.reload", "Reload config"},
    {"admin.dashboard.reload_hint", "Only replaces the service; listener address changes need a process restart."},
    {"admin.dashboard.sites", "Sites"},
    {"admin.dashboard.mode", "Mode"},
    {"admin.dashboard.namespace", "Namespace"},
    {"admin.dashboard.enforcement", "Enforcement"},
    {"admin.dashboard.default_threshold", "Default threshold"},
    {"admin.sessions.heading", "Sessions"},
    {"admin.sessions.hint", "Latest 200, ordered by last activity."},
    {"admin.sessions.site", "Site"},
    {"admin.sessions.user", "User"},
    {"admin.sessions.score", "Score"},
    {"admin.sessions.factors", "Factors"},
    {"admin.sessions.login_time", "Login time"},
    {"admin.sessions.last_seen", "Last seen"},
    {"admin.sessions.absolute_exp", "Absolute expiry"},
    {"admin.sessions.revoke", "Revoke"},
    {"admin.users.heading", "Users"},
    {"admin.users.file_readonly", "File-based namespaces are read-only."},
    {"admin.users.unsupported_store", "This namespace does not support management operations."},
    {"admin.users.username", "Username"},
    {"admin.users.groups", "Groups"},
    {"admin.users.status", "Status"},
    {"admin.users.actions", "Actions"},
    {"admin.users.disabled", "Disabled"},
    {"admin.users.active", "Active"},
    {"admin.users.new_password", "New password"},
    {"admin.users.change_password", "Change password"},
    {"admin.users.enable", "Enable"},
    {"admin.users.disable", "Disable"},
    {"admin.users.reset_totp", "Reset TOTP"},
    {"admin.users.create", "Create user"},
    {"admin.users.password", "Password"},
    {"admin.users.groups_field", "Groups (comma separated)"},
    {"admin.users.create_submit", "Create"},
    {"admin.audit.heading", "Audit"},
    {"admin.audit.hint", "Latest 200 entries."},
    {"admin.audit.time", "Time"},
    {"admin.audit.event", "Event"},
    {"admin.audit.outcome", "Outcome"},
    {"admin.audit.detail", "Detail"},
    {"admin.config.heading", "Config"},
    {"admin.config.file", "File"},
    {"admin.config.edit", "Edit"},
    {"admin.config.edit_heading", "Edit {}"},
    {"admin.config.validate_only", "Validate only"},
    {"admin.config.validate_save", "Validate and save"},
    {"admin.config.sandbox_hint", "The whole config is loaded in a sandbox before saving; a failed validation writes nothing."},
    {"admin.config.edit_title", "Edit config"},
    {"admin.config.error.resolve_path", "Cannot resolve path: {}"},
    {"admin.config.error.not_allowed", "Only the main config or sites.d/*.toml may be edited: {}"},
    {"admin.config.error.sensitive_key", "This file changes a sensitive key {} (path, listener, or credential). To allow it, set server.admin_allow_sensitive_changes = true in the config and restart."},
    {"admin.list_separator", "; "},
    {"admin.notice.reloaded", "Configuration reloaded."},
    {"admin.notice.session_revoked", "Session revoked."},
    {"admin.error.session_not_found", "Session not found."},
    {"admin.confirm.revoke_session", "Revoke this session?"},
    {"admin.error.namespace", "Unknown or read-only namespace: {}"},
    {"admin.error.empty_credentials", "Username and password are required."},
    {"admin.notice.user_created", "User created: {}"},
    {"admin.error.user_exists", "User already exists: {}"},
    {"admin.confirm.disable_user", "Disable this user? Existing sessions stay valid for now."},
    {"admin.confirm.reset_totp", "Reset this user's TOTP and recovery codes?"},
    {"admin.error.user_not_found", "User not found: {}"},
    {"admin.error.password_too_short", "Password is too short."},
    {"admin.notice.password_updated", "Password updated."},
    {"admin.error.update_password_failed", "Failed to update the password."},
    {"admin.notice.user_disabled", "User disabled."},
    {"admin.notice.user_enabled", "User enabled."},
    {"admin.error.update_status_failed", "Failed to update the user status."},
    {"admin.notice.totp_reset", "TOTP and recovery codes reset."},
    {"admin.notice.validated", "Validation passed; not written yet."},
    {"admin.error.backup_failed", "Could not back up the current file: {}"},
    {"admin.error.reload_failed_restored", "Reload failed; restored the previous content."},
    {"admin.error.restore_failed_hint", " (but restoring the file failed; check manually)"},
    {"admin.notice.saved_reloaded", "Saved and reloaded."},
    {"admin.confirm.title", "Please confirm"},
    {"admin.confirm.heading", "Please confirm"},
    {"admin.confirm.submit", "Confirm"},
    {"admin.confirm.cancel", "Cancel"},
    {"email.otp.subject", "Sign-in code - {}"},
    {"email.otp.body", "Your verification code is {}; it expires in 10 minutes.\n\nIf you did not try to sign in, ignore this message.\n"},
    {"email.reset.subject", "Reset password - {}"},
    {"email.reset.body", "Open the link below to reset your password. It is valid for 10 minutes and can be used once:\n{}\n\nIf you did not request a reset, ignore this message.\n"},
};

const std::map<std::string, const Entry*>& table() {
    static const std::map<std::string, const Entry*> t = [] {
        std::map<std::string, const Entry*> m;
        for (const auto& e : kEntries) m.emplace(e.key, &e);
        return m;
    }();
    return t;
}

thread_local Lang g_lang = Lang("zh-cn");

std::string TrimAscii(const std::string& value) {
    std::size_t begin = 0;
    while (begin < value.size() &&
           (value[begin] == ' ' || value[begin] == '\t' || value[begin] == '\r' ||
            value[begin] == '\n')) {
        ++begin;
    }
    std::size_t end = value.size();
    while (end > begin &&
           (value[end - 1] == ' ' || value[end - 1] == '\t' || value[end - 1] == '\r' ||
            value[end - 1] == '\n')) {
        --end;
    }
    return value.substr(begin, end - begin);
}

std::string LowerAscii(std::string value) {
    for (char& c : value) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return value;
}

std::string NormalizeTag(const std::string& raw) {
    std::string value = TrimAscii(raw);
    const std::size_t dot = value.find('.');
    if (dot != std::string::npos) value.resize(dot);
    const std::size_t at = value.find('@');
    if (at != std::string::npos) value.resize(at);
    const std::size_t colon = value.find(':');
    if (colon != std::string::npos) value.resize(colon);
    value = LowerAscii(value);
    std::string out;
    bool last_dash = true;
    for (char c : value) {
        if (c == '_') c = '-';
        if (c == '-') {
            if (last_dash) continue;
            last_dash = true;
            out.push_back(c);
        } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
            last_dash = false;
            out.push_back(c);
        } else {
            return {};
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    if (out == "c" || out == "posix" || out.empty()) return {};
    if (out == "zh") return "zh-cn";
    if (out == "en") return "en-us";
    return out;
}

std::string CanonicalTag(const std::string& normalized) {
    if (normalized == "zh-cn") return "zh-CN";
    if (normalized == "en-us") return "en-US";
    std::string out;
    std::size_t start = 0;
    bool first = true;
    while (start <= normalized.size()) {
        const std::size_t dash = normalized.find('-', start);
        std::string part = normalized.substr(
            start, dash == std::string::npos ? std::string::npos : dash - start);
        if (!first && part.size() == 2 &&
            std::all_of(part.begin(), part.end(),
                        [](unsigned char c) { return std::isalpha(c); })) {
            part[0] = static_cast<char>(
                std::toupper(static_cast<unsigned char>(part[0])));
            part[1] = static_cast<char>(
                std::toupper(static_cast<unsigned char>(part[1])));
        } else if (!first && part.size() == 4 &&
                   std::all_of(part.begin(), part.end(),
                               [](unsigned char c) { return std::isalpha(c); })) {
            part[0] = static_cast<char>(
                std::toupper(static_cast<unsigned char>(part[0])));
        }
        if (!out.empty()) out.push_back('-');
        out += part;
        first = false;
        if (dash == std::string::npos) break;
        start = dash + 1;
    }
    return out;
}

std::string EnvValue(const char* name) {
    const char* value = std::getenv(name);
    return value == nullptr ? std::string{} : std::string(value);
}

std::string ExecutableDir() {
#ifdef __linux__
    char buffer[PATH_MAX];
    const ssize_t length = readlink("/proc/self/exe", buffer, sizeof(buffer) - 1);
    if (length > 0) {
        buffer[length] = '\0';
        return std::filesystem::path(buffer).parent_path().string();
    }
#endif
    return {};
}

std::vector<std::string> BuildLocaleDirs() {
    std::vector<std::string> dirs;
    auto add = [&dirs](const std::filesystem::path& path) {
        if (path.empty()) return;
        const std::string value = path.lexically_normal().string();
        if (value.empty()) return;
        if (std::find(dirs.begin(), dirs.end(), value) == dirs.end()) {
            dirs.push_back(value);
        }
    };

    const std::string override_dir = TrimAscii(EnvValue("SHA_LOCALE_DIR"));
    if (!override_dir.empty()) add(override_dir);
    const std::string po_override = TrimAscii(EnvValue("SHA_PO_DIR"));
    if (!po_override.empty()) add(po_override);

    const std::string exe_dir = ExecutableDir();
    if (!exe_dir.empty()) {
        const std::filesystem::path base(exe_dir);
        add(base / "po");
        add(base / "locale");
        add(base.parent_path() / "po");
        add(base.parent_path() / "share" / "smart-http-auth" / "po");
    }
    add("/usr/local/share/smart-http-auth/po");
    add("/usr/share/smart-http-auth/po");
    if (SHA_INSTALL_PO_DIR[0] != '\0') add(std::filesystem::path(SHA_INSTALL_PO_DIR));
    if (SHA_PO_DIR[0] != '\0') add(std::filesystem::path(SHA_PO_DIR));
    return dirs;
}

const std::vector<std::string>& LocaleDirs() {
    static const std::vector<std::string> dirs = BuildLocaleDirs();
    return dirs;
}

std::string NormalizeLocaleKey(const std::string& tag) {
    std::string key = LowerAscii(TrimAscii(tag));
    for (char& c : key) {
        if (c == '-') c = '_';
    }
    return key;
}

std::vector<std::string> CandidateLocaleKeys(const std::string& normalized) {
    std::vector<std::string> keys;
    auto add = [&keys](const std::string& key) {
        if (key.empty()) return;
        if (std::find(keys.begin(), keys.end(), key) == keys.end()) keys.push_back(key);
    };
    const std::string key = NormalizeLocaleKey(normalized);
    add(key);
    const std::size_t dash = key.find('_');
    const std::string base = dash == std::string::npos ? key : key.substr(0, dash);
    if (base == "zh") {
        const bool traditional = key.find("hant") != std::string::npos ||
                                 key.find("tw") != std::string::npos ||
                                 key.find("hk") != std::string::npos ||
                                 key.find("mo") != std::string::npos;
        if (traditional) {
            add("zh_hant");
            add("zh_tw");
            add("zh_hk");
        } else {
            add("zh_hans");
            add("zh_cn");
            add("zh_sg");
        }
        add("zh");
        return keys;
    }
    add(base);
    return keys;
}

std::string FindCatalogFile(const std::string& normalized) {
    namespace fs = std::filesystem;
    const std::vector<std::string> keys = CandidateLocaleKeys(normalized);
    for (const std::string& dir : LocaleDirs()) {
        std::error_code ec;
        if (!fs::is_directory(dir, ec)) continue;
        std::unordered_map<std::string, std::string> index;
        for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
            if (!it->is_regular_file(ec)) continue;
            const fs::path& path = it->path();
            if (LowerAscii(path.extension().string()) != ".po") continue;
            index.emplace(NormalizeLocaleKey(path.stem().string()), path.string());
        }
        for (const std::string& key : keys) {
            const auto found = index.find(key);
            if (found != index.end()) return found->second;
        }
    }
    return {};
}

bool LanguageExists(const std::string& normalized) {
    if (normalized.empty()) return false;
    if (normalized == "en-us") return true;
    if (normalized.rfind("en-", 0) == 0) return true;
    return !FindCatalogFile(normalized).empty();
}

std::string ResolveAvailable(const std::string& setting) {
    const std::string trimmed = TrimAscii(setting);
    if (trimmed.empty()) return {};
    const std::string normalized = NormalizeTag(trimmed);
    if (normalized.empty()) return {};
    if (!LanguageExists(normalized)) return {};
    return normalized;
}

std::string LocaleFromEnv() {
    for (const char* name : {"LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"}) {
        const std::string resolved = ResolveAvailable(EnvValue(name));
        if (!resolved.empty()) return resolved;
    }
    return {};
}

std::string DefaultNormalized() {
    const std::string configured = ResolveAvailable(EnvValue("SHA_LANG"));
    if (!configured.empty()) return configured;
    if (LanguageExists("zh-cn")) return "zh-cn";
    return "en-us";
}

// ---------------------------------------------------------------------------
// Minimal gettext .po reader (msgctxt = message key)
// ---------------------------------------------------------------------------

std::string DecodePoString(const std::string& input, bool& ok) {
    ok = true;
    if (input.size() < 2 || input.front() != '"' || input.back() != '"') {
        ok = false;
        return {};
    }
    std::string out;
    for (std::size_t i = 1; i + 1 < input.size(); ++i) {
        const char c = input[i];
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (i + 2 > input.size()) {
            ok = false;
            break;
        }
        const char escape = input[++i];
        switch (escape) {
            case 'n': out.push_back('\n'); break;
            case 't': out.push_back('\t'); break;
            case 'r': out.push_back('\r'); break;
            case 'a': out.push_back('\a'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'v': out.push_back('\v'); break;
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case 'x': {
                unsigned value = 0;
                int digits = 0;
                while (i + 1 < input.size() - 1 && digits < 2) {
                    const char h = input[i + 1];
                    unsigned digit = 0;
                    if (h >= '0' && h <= '9') digit = static_cast<unsigned>(h - '0');
                    else if (h >= 'a' && h <= 'f') digit = static_cast<unsigned>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') digit = static_cast<unsigned>(h - 'A' + 10);
                    else break;
                    value = value * 16 + digit;
                    ++i;
                    ++digits;
                }
                if (digits > 0) out.push_back(static_cast<char>(value));
                break;
            }
            default:
                if (escape >= '0' && escape <= '7') {
                    unsigned value = static_cast<unsigned>(escape - '0');
                    for (int n = 0; n < 2 && i + 1 < input.size() - 1; ++n) {
                        const char o = input[i + 1];
                        if (o < '0' || o > '7') break;
                        value = value * 8 + static_cast<unsigned>(o - '0');
                        ++i;
                    }
                    out.push_back(static_cast<char>(value));
                } else {
                    out.push_back(escape);
                }
                break;
        }
    }
    return out;
}

struct Catalog {
    std::unordered_map<std::string, std::string> entries;  // msgctxt -> msgstr
};

std::shared_ptr<Catalog> ParsePoFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return nullptr;
    auto catalog = std::make_shared<Catalog>();
    std::string raw;
    bool first_line = true;
    std::string msgctxt;
    std::string msgid;
    std::string msgstr;
    std::string current_field;
    bool fuzzy = false;
    bool obsolete = false;
    bool seen_msgid = false;
    bool seen_msgstr = false;

    auto reset = [&]() {
        msgctxt.clear();
        msgid.clear();
        msgstr.clear();
        current_field.clear();
        fuzzy = false;
        obsolete = false;
        seen_msgid = false;
        seen_msgstr = false;
    };
    auto finish = [&]() {
        if (seen_msgid && seen_msgstr && !fuzzy && !obsolete && !msgctxt.empty() &&
            !msgstr.empty()) {
            catalog->entries[msgctxt] = msgstr;
        }
        reset();
    };

    while (std::getline(in, raw)) {
        if (first_line) {
            first_line = false;
            if (raw.size() >= 3 &&
                static_cast<unsigned char>(raw[0]) == 0xEF &&
                static_cast<unsigned char>(raw[1]) == 0xBB &&
                static_cast<unsigned char>(raw[2]) == 0xBF) {
                raw.erase(0, 3);
            }
        }
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        const std::string line = TrimAscii(raw);
        if (line.empty()) {
            finish();
            continue;
        }
        if (line.rfind("#~", 0) == 0) {
            if (seen_msgid || seen_msgstr || !msgctxt.empty()) finish();
            continue;
        }
        if (line.rfind("#,", 0) == 0) {
            if (line.find("fuzzy") != std::string::npos) fuzzy = true;
            continue;
        }
        if (line[0] == '#') continue;
        if (line.rfind("msgctxt", 0) == 0) {
            current_field = "msgctxt";
            const std::size_t quote = line.find('"');
            if (quote != std::string::npos) {
                bool ok = false;
                msgctxt += DecodePoString(line.substr(quote), ok);
            }
            continue;
        }
        if (line.rfind("msgid_plural", 0) == 0) {
            current_field = "msgid_plural";
            continue;
        }
        if (line.rfind("msgid", 0) == 0) {
            if (seen_msgid) finish();
            current_field = "msgid";
            seen_msgid = true;
            const std::size_t quote = line.find('"');
            if (quote != std::string::npos) {
                bool ok = false;
                msgid += DecodePoString(line.substr(quote), ok);
            }
            continue;
        }
        if (line.rfind("msgstr", 0) == 0) {
            const std::size_t quote = line.find('"');
            const std::string prefix =
                quote == std::string::npos ? line : line.substr(0, quote);
            const bool plural = prefix.find('[') != std::string::npos;
            const bool first_plural = !plural || line.rfind("msgstr[0]", 0) == 0;
            current_field = first_plural ? "msgstr" : "ignored";
            if (first_plural) {
                seen_msgstr = true;
                if (quote != std::string::npos) {
                    bool ok = false;
                    msgstr += DecodePoString(line.substr(quote), ok);
                }
            }
            continue;
        }
        if (line[0] == '"') {
            bool ok = false;
            const std::string value = DecodePoString(line, ok);
            if (!ok) continue;
            if (current_field == "msgctxt") msgctxt += value;
            else if (current_field == "msgid") msgid += value;
            else if (current_field == "msgstr") msgstr += value;
            continue;
        }
    }
    finish();
    return catalog;
}

std::shared_ptr<Catalog> CatalogForTag(const std::string& normalized) {
    if (normalized.empty() || normalized == "en-us") return nullptr;
    static std::mutex mu;
    static std::unordered_map<std::string, std::shared_ptr<Catalog>> cache;
    std::lock_guard<std::mutex> lock(mu);
    const auto found = cache.find(normalized);
    if (found != cache.end()) return found->second;
    const std::string file = FindCatalogFile(normalized);
    std::shared_ptr<Catalog> catalog =
        file.empty() ? nullptr : ParsePoFile(file);
    cache.emplace(normalized, catalog);
    return catalog;
}

}  // namespace

const Lang Lang::En = Lang("en-us");
const Lang Lang::Zh = Lang("zh-cn");

void set_language_setting(const std::string& setting) {
    std::string s = ResolveAvailable(setting);
    if (s.empty()) s = LocaleFromEnv();
    if (s.empty()) s = DefaultNormalized();
    g_lang = Lang(s);
}

LanguageScope::LanguageScope(const std::string& setting) : previous_(g_lang.code) {
    set_language_setting(setting);
}

LanguageScope::~LanguageScope() { g_lang = Lang(previous_); }

Lang current_language() { return g_lang; }

std::string language_code() { return CanonicalTag(g_lang.code); }

std::string normalize_language_tag(std::string raw) {
    const std::string s = ResolveAvailable(raw);
    if (s.empty()) return {};
    return CanonicalTag(s);
}

bool language_available(const std::string& setting) {
    return !ResolveAvailable(setting).empty();
}

std::string language_label(const std::string& code) {
    const std::string tag = CanonicalTag(NormalizeTag(code));
    if (tag == "zh-CN") return "中文";
    if (tag.rfind("en", 0) == 0) return "EN";
    return tag.empty() ? code : tag;
}

std::string default_language_tag() { return CanonicalTag(DefaultNormalized()); }

const std::vector<std::string>& supported_languages() {
    static const std::vector<std::string> langs = [] {
        std::vector<std::string> out = {"auto", "en-US"};
        std::vector<std::string> discovered;
        namespace fs = std::filesystem;
        for (const std::string& dir : LocaleDirs()) {
            std::error_code ec;
            if (!fs::is_directory(dir, ec)) continue;
            for (fs::directory_iterator it(dir, ec), end; !ec && it != end;
                 it.increment(ec)) {
                if (!it->is_regular_file(ec)) continue;
                const fs::path& path = it->path();
                if (LowerAscii(path.extension().string()) != ".po") continue;
                const std::string norm = NormalizeTag(path.stem().string());
                if (norm.empty() || !LanguageExists(norm)) continue;
                const std::string tag = CanonicalTag(norm);
                if (tag == "en-US" || tag == "zh-CN") continue;
                if (std::find(discovered.begin(), discovered.end(), tag) ==
                    discovered.end()) {
                    discovered.push_back(tag);
                }
            }
        }
        std::sort(discovered.begin(), discovered.end());
        if (LanguageExists("zh-cn")) out.push_back("zh-CN");
        for (const auto& tag : discovered) out.push_back(tag);
        return out;
    }();
    return langs;
}

std::string negotiate_accept_language(std::string_view header) {
    struct Preference {
        double quality;
        std::size_t order;
        std::string tag;
    };
    std::vector<Preference> prefs;
    std::size_t start = 0;
    std::size_t order = 0;
    while (start <= header.size()) {
        const std::size_t comma = header.find(',', start);
        const std::string_view item =
            header.substr(start, comma == std::string_view::npos
                                     ? std::string_view::npos
                                     : comma - start);
        std::string_view tag_part = item;
        double quality = 1.0;
        const std::size_t semicolon = item.find(';');
        if (semicolon != std::string_view::npos) {
            tag_part = item.substr(0, semicolon);
            std::string params(item.substr(semicolon + 1));
            std::size_t pos = 0;
            while (pos < params.size()) {
                const std::size_t next = params.find(';', pos);
                const std::string param =
                    TrimAscii(params.substr(pos, next == std::string::npos
                                                     ? std::string::npos
                                                     : next - pos));
                if (!param.empty()) {
                    const std::size_t equals = param.find('=');
                    if (equals != std::string::npos) {
                        const std::string name =
                            LowerAscii(TrimAscii(param.substr(0, equals)));
                        if (name == "q") {
                            const std::string value =
                                TrimAscii(param.substr(equals + 1));
                            char* end = nullptr;
                            const double parsed = std::strtod(value.c_str(), &end);
                            if (end != value.c_str()) quality = parsed;
                        }
                    }
                }
                if (next == std::string::npos) break;
                pos = next + 1;
            }
        }
        const std::string tag = TrimAscii(std::string(tag_part));
        if (!tag.empty()) {
            prefs.push_back({quality, order++, tag});
        }
        if (comma == std::string_view::npos) break;
        start = comma + 1;
    }
    std::stable_sort(prefs.begin(), prefs.end(),
                     [](const Preference& a, const Preference& b) {
                         if (a.quality != b.quality) return a.quality > b.quality;
                         return a.order < b.order;
                     });
    for (const Preference& pref : prefs) {
        if (pref.quality <= 0.0) continue;
        const std::string resolved = ResolveAvailable(pref.tag);
        if (!resolved.empty()) return CanonicalTag(resolved);
    }
    return CanonicalTag(DefaultNormalized());
}

std::string tr(std::string_view key) {
    const auto it = table().find(std::string(key));
    if (it == table().end()) return std::string(key);
    if (g_lang.code != "en-us") {
        if (auto catalog = CatalogForTag(g_lang.code)) {
            const auto found = catalog->entries.find(std::string(key));
            if (found != catalog->entries.end() && !found->second.empty()) {
                return found->second;
            }
        }
    }
    return it->second->en;
}

std::string tr_args(std::string_view key, const std::vector<std::string>& args) {
    const std::string pattern = tr(key);
    std::string out;
    std::size_t pos = 0;
    std::size_t arg = 0;
    while (true) {
        const std::size_t found = pattern.find("{}", pos);
        if (found == std::string::npos) {
            out.append(pattern, pos, std::string::npos);
            break;
        }
        out.append(pattern, pos, found - pos);
        if (arg < args.size()) {
            out += args[arg++];
        } else {
            out += "{}";
        }
        pos = found + 2;
    }
    return out;
}

}  // namespace sha::i18n
