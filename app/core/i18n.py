"""Server-side i18n for email and Telegram notifications."""

from typing import Literal

Locale = Literal["zh-TW", "en"]

# Key format: "{category}_{locale}" — flat keys with locale suffix
_translations: dict[str, str] = {
    # ── Login notification (email) ──
    "login_email_subject_zh-TW": "Tripper Diary 帳號新登入通知 ({method})",
    "login_email_subject_en": "New login to your Tripper Diary account ({method})",
    "login_email_body_zh-TW": """Hi {name}，

偵測到您的 Tripper Diary 帳號有新登入。

  • 時間：{time}
  • 方式：{method}
  • IP：{ip}

如果是您本人操作，無需理會此信件。

如果不是您本人操作，請立即更改您的 OAuth 密碼並聯絡支援團隊。

—
Tripper Diary 安全團隊""",
    "login_email_body_en": """Hi {name},

A new login was detected on your Tripper Diary account.

  • Time:    {time}
  • Method:  {method}
  • IP:      {ip}

If this was you, no action is needed.

If you did not perform this login, please change your OAuth account password
and contact support immediately.

—
Tripper Diary Security Team""",
    # ── Login notification (Telegram) ──
    "login_telegram_zh-TW": "🔐 *Tripper Diary 新登入通知*\n\nHi {name}，\n\n• 時間：{time}\n• 方式：{method}\n• IP：{ip}\n\n如果不是您本人操作，請立即保護您的帳號。",
    "login_telegram_en": "🔐 *New login to Tripper Diary*\n\nHi {name},\n\n• Time: {time}\n• Method: {method}\n• IP: {ip}\n\nIf this wasn't you, please secure your account immediately.",
    # ── Admin action notification (email) ──
    "admin_email_subject_zh-TW": "Tripper Diary 管理員操作通知",
    "admin_email_subject_en": "Admin action on your Tripper Diary account",
    "admin_email_body_zh-TW": """Hi {name}，

管理員已對您的 Tripper Diary 帳號執行以下操作：

  • 操作：{action}
  • 詳細資訊：{details}

如果您認為這是誤操作，請立即聯絡支援團隊。

—
Tripper Diary 安全團隊""",
    "admin_email_body_en": """Hi {name},

An administrator has performed the following action on your Tripper Diary account:

  • Action: {action}
  • Details: {details}

If you believe this was done in error, please contact support immediately.

—
Tripper Diary Security Team""",
    # ── Admin action notification (Telegram) ──
    "admin_telegram_zh-TW": "⚠️ *Tripper Diary 管理員操作通知*\n\nHi {name}，\n\n• 操作：{action}\n• 詳細資訊：{details}\n\n如果您認為這是誤操作，請立即聯絡支援團隊。",
    "admin_telegram_en": "⚠️ *Admin Action on your Tripper Diary account*\n\nHi {name},\n\n• Action: {action}\n• Details: {details}\n\nIf you believe this was done in error, please contact support immediately.",
    # ── Failed login notification (email) ──
    "login_failed_email_subject_zh-TW": "⚠️ Tripper Diary 登入失敗通知 ({method})",
    "login_failed_email_subject_en": "⚠️ Failed login attempt on your Tripper Diary account ({method})",
    "login_failed_email_body_zh-TW": """Hi {name}，

有人嘗試登入您的 Tripper Diary 帳號但失敗了。

  • 時間：{time}
  • 方式：{method}
  • IP：{ip}

如果您沒有進行此操作，建議您立即更改 OAuth 密碼並啟用兩步驟驗證。

—
Tripper Diary 安全團隊""",
    "login_failed_email_body_en": """Hi {name},

Someone attempted to log in to your Tripper Diary account but failed.

  • Time:    {time}
  • Method:  {method}
  • IP:      {ip}

If this wasn't you, please change your OAuth account password and enable two-factor authentication.

—
Tripper Diary Security Team""",
    # ── Failed login notification (Telegram) ──
    "login_failed_telegram_zh-TW": "⚠️ *Tripper Diary 登入失敗通知*\n\nHi {name}，\n\n有人嘗試登入您的帳號但失敗了。\n\n• 時間：{time}\n• 方式：{method}\n• IP：{ip}\n\n如果您沒有進行此操作，請立即保護您的帳號。",
    "login_failed_telegram_en": "⚠️ *Failed login attempt on Tripper Diary*\n\nHi {name},\n\nSomeone attempted to log in to your account but failed.\n\n• Time: {time}\n• Method: {method}\n• IP: {ip}\n\nIf this wasn't you, please secure your account immediately.",
    # ── Method labels ──
    "method_oauth:google_zh-TW": "Google 登入",
    "method_oauth:google_en": "Google OAuth",
    "method_oauth:github_zh-TW": "GitHub 登入",
    "method_oauth:github_en": "GitHub OAuth",
    "method_oauth:oidc_zh-TW": "第三方 OAuth 登入",
    "method_oauth:oidc_en": "Third-party OAuth",
    "method_passkey_zh-TW": "Passkey",
    "method_passkey_en": "Passkey",
    # ── Action labels ──
    "action_delete_user_zh-TW": "帳號已刪除",
    "action_delete_user_en": "Account Deleted",
    "action_reset_master_key_zh-TW": "主密鑰已重設",
    "action_reset_master_key_en": "Master Key Reset",
    "action_delete_public_entry_zh-TW": "公開日記已刪除",
    "action_delete_public_entry_en": "Public Entry Deleted",
}


def t(key: str, locale: Locale = "en", **kwargs: str | int) -> str:
    """Translate a key into the given locale, formatting with kwargs."""
    locale_key = f"{key}_{locale}"
    fallback_key = f"{key}_en"
    text = _translations.get(locale_key) or _translations.get(fallback_key) or key
    if kwargs:
        for k, v in kwargs.items():
            text = text.replace(f"{{{k}}}", str(v))
    return text


def method_label(method: str, locale: Locale = "en") -> str:
    """Get a human-readable label for an auth method."""
    return t(f"method_{method}", locale)


def action_label(action: str, locale: Locale = "en") -> str:
    """Get a human-readable label for an admin action."""
    return t(f"action_{action}", locale)
