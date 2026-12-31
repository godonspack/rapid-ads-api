// ============================================================
// RAPID ADS API — CLOUDFLARE WORKER
// Monetag Rewarded Interstitial + Rewarded Popup
// ============================================================

const CONFIG = {
  APP_NAME: "Rapid Ads",
  OFFERWALL_PUBLIC_KEY: "f22a832ea389c282f745d97694415f74",

  MONETAG_ZONE_ID: "12109194",

  // Rewarded Interstitial
  MONETAG_REWARD_UNITS: 30000,
  MONETAG_DAILY_LIMIT: 100,
  MONETAG_COOLDOWN_SECONDS: 120,
  MONETAG_RESERVATION_SECONDS: 120,

  // Rewarded Popup
  MONETAG_POPUP_REWARD_UNITS: 20000,
  MONETAG_POPUP_DAILY_LIMIT: 50,
  MONETAG_POPUP_COOLDOWN_SECONDS: 120,
  MONETAG_POPUP_REUSE_SECONDS: 900,
  MONETAG_POPUP_PREFIX: "rapop_",

  MONETAG_REWARD_CURRENCY: "USDT",
  REWARD_UNITS_PER_USDT: 100000000,

  FAUCETPAY_API_BASE: "https://faucetpay.io/api/v2",
  TELEGRAM_AUTH_MAX_AGE: 86400,
  TELEGRAM_CHANNEL_ID: "@rapidads_channel",
  TELEGRAM_CHANNEL_URL: "https://t.me/rapidads_channel",

 // LiteBits — safe mode (record rewards only; no payouts)
LITEBITS_PLACEMENT_ID: "bee02ff9-a9f0-41c0-987c-7762f4bda93e",
LITEBITS_REWARD_UNITS: 10000,
LITEBITS_MINIMUM_EARNING_SATS: 2,

  PAYOUTS_ENABLED: true
};


class DeviceAdminError extends Error {
  constructor(message = "Administrator authorization failed.") {
    super(message);
    this.name = "DeviceAdminError";
  }
}

class DeviceBindingError extends Error {
  constructor() {
    super("This installation is already linked to another Telegram account or this account is linked to another installation. Contact support for a protected device reset.");
    this.name = "DeviceBindingError";
  }
}

class IpAccessDeniedError extends Error {
  constructor(reason) {
    super(reason || "Access is unavailable from VPN, proxy, or hosting connections.");
    this.name = "IpAccessDeniedError";
  }
}

class IpVerificationUnavailableError extends Error {
  constructor() {
    super("Rapid Ads security verification is temporarily unavailable. Please try again shortly.");
    this.name = "IpVerificationUnavailableError";
  }
}

// ============================================================
// ADSLAB IP THREAT CHECK
// ============================================================

const ADSLAB_CACHE_TTL_SECONDS = 6 * 60 * 60;

function getTrustedClientIp(request) {
  // Cloudflare overwrites this header at its edge. Never accept an IP
  // address supplied in the request body or query string.
  return String(request.headers.get("CF-Connecting-IP") || "").trim();
}

function makeIpCacheKey(request, ip) {
  const cacheUrl = new URL(request.url);
  cacheUrl.pathname = `/__rapid_ads_internal_ip_cache/${encodeURIComponent(ip)}`;
  cacheUrl.search = "";
  return new Request(cacheUrl.toString(), { method: "GET" });
}

async function checkAdsLabIp(request, env) {
  const ip = getTrustedClientIp(request);
  const apiKey = env.ADSLAB_API_KEY;

  if (!ip || ip.length > 100 || !apiKey) {
    throw new IpVerificationUnavailableError();
  }

  const cacheKey = makeIpCacheKey(request, ip);
  try {
    const cached = await caches.default.match(cacheKey);
    if (cached) {
      const verdict = await cached.json();
      if (verdict && verdict.allowed === false) {
        throw new IpAccessDeniedError(verdict.reason);
      }
      if (verdict && verdict.allowed === true) return;
    }
  } catch (error) {
    if (error instanceof IpAccessDeniedError) throw error;
    // Cache failures must not disable the live security check.
  }

  const endpoint = new URL("https://adslab.me/api/v1/anti-proxy/check");
  endpoint.searchParams.set("key", apiKey);
  endpoint.searchParams.set("ip", ip);

  let response;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 7000);
    try {
      response = await fetch(endpoint.toString(), {
        method: "GET",
        headers: { "Accept": "application/json" },
        signal: controller.signal
      });
    } finally {
      clearTimeout(timeout);
    }
  } catch (error) {
    console.error("AdsLab request failed:", error?.name || "network error");
    throw new IpVerificationUnavailableError();
  }

  if (!response.ok) {
    console.error("AdsLab returned HTTP status:", response.status);
    throw new IpVerificationUnavailableError();
  }

  let data;
  try {
    data = await response.json();
  } catch {
    throw new IpVerificationUnavailableError();
  }

  if (!data || data.status !== "success" || data.query !== ip) {
    console.error("AdsLab returned an invalid or unsuccessful response.");
    throw new IpVerificationUnavailableError();
  }

  // AdsLab's documented response exposes proxy and hosting booleans.
  // Its product description includes VPN and bot detection; proxy=true
  // is treated as the provider's combined proxy/VPN classification.
  const isBlocked = data.proxy === true || data.hosting === true || data.bot === true;
  const reason = data.proxy === true
    ? "Your connection has been identified as a VPN or proxy. Please disable it and try again."
    : data.hosting === true
      ? "Access from hosting or datacenter connections is not permitted. Please use a regular mobile or residential connection."
      : "Your connection has been flagged by Rapid Ads security.";

  const verdict = { allowed: !isBlocked, reason: isBlocked ? reason : null };
  try {
    await caches.default.put(
      cacheKey,
      new Response(JSON.stringify(verdict), {
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": `public, max-age=${ADSLAB_CACHE_TTL_SECONDS}`
        }
      })
    );
  } catch (error) {
    console.warn("AdsLab verdict cache write failed:", error?.message || "unknown error");
  }

  if (isBlocked) throw new IpAccessDeniedError(reason);
}

function isAdsLabExemptRoute(path) {
  // Public health checks and trusted server-to-server callbacks must not
  // be evaluated using the provider's or bot server's IP address.
  return path === "/" ||
    path === "/health" ||
    path === "/monetag-postback" ||
    path === "/litebits-callback" ||
    path === "/referral-connectivity-test" ||
    // TBC bot server-to-server requests are authenticated inside each
    // handler with the timestamped TBC_SHARED_SECRET HMAC signature.
    // Do not classify the bot server's hosting IP as an end-user IP.
    path === "/daily-bonus-access" ||
    path === "/daily-bonus-challenge" ||
    path === "/daily-bonus-claim" ||
    // Offerwall.GG server callback is exempt from end-user IP screening;
    // every request is authenticated with the placement HMAC secret.
    path === "/offerwall-postback" ||
    // Tasqo callback is authenticated using the placement HMAC secret.
    path === "/tasqo-postback" ||
    // FaucetPay Merchant callback is verified server-to-server using its one-time token.
    path === "/faucetpay-merchant-callback";
}


// ============================================================
// MAIN WORKER
// ============================================================

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const path = url.pathname;

      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: corsHeaders()
        });
      }

      if (!isAdsLabExemptRoute(path)) {
        await checkAdsLabIp(request, env);
      }

      if (path === "/health" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          service: CONFIG.APP_NAME,
          status: "online",
          payouts_enabled: CONFIG.PAYOUTS_ENABLED,
          timestamp: new Date().toISOString()
        });
      }

      if (path === "/" && request.method === "GET") {
        return jsonResponse({
          ok: true,
          service: CONFIG.APP_NAME,
          message: "Rapid Ads API is running."
        });
      }

      if (path === "/marketplace/advertiser" && request.method === "POST") {
        return await handleMarketplaceAdvertiser(request, env);
      }

      if (path === "/marketplace/dashboard" && request.method === "POST") {
        return await handleMarketplaceDashboard(request, env);
      }

      if (path === "/marketplace/deposit-create" && request.method === "POST") {
        return await handleMarketplaceDepositCreate(request, env);
      }

      if (path === "/faucetpay-merchant-callback" && request.method === "POST") {
        return await handleFaucetPayMerchantCallback(request, env);
      }

      if (path === "/marketplace/campaign-create" && request.method === "POST") {
        return await handleMarketplaceCampaignCreate(request, env);
      }

      if (path === "/marketplace/campaign-update" && request.method === "POST") {
        return await handleMarketplaceCampaignUpdate(request, env);
      }

      if (path === "/marketplace/campaign-submit" && request.method === "POST") {
        return await handleMarketplaceCampaignSubmit(request, env);
      }

      if (path === "/admin/marketplace-campaigns" && request.method === "POST") {
        return await handleAdminMarketplaceCampaigns(request, env);
      }

      if (path === "/admin/marketplace-campaign-review" && request.method === "POST") {
        return await handleAdminMarketplaceCampaignReview(request, env);
      }

      if (path === "/admin/marketplace-settings" && request.method === "POST") {
        return await handleAdminMarketplaceSettings(request, env);
      }

      if (path === "/channel-membership" && request.method === "POST") {
        return await handleChannelMembership(request, env);
      }

      if (path === "/faucetpay-email" && request.method === "POST") {
        return await handleFaucetPayEmail(request, env);
      }

      if (path === "/register-referral" && request.method === "POST") {
        return await handleRegisterReferral(request, env);
      }

      if (path === "/referral-dashboard" && request.method === "POST") {
        return await handleReferralDashboard(request, env);
      }

      if (path === "/referral-connectivity-test" && request.method === "POST") {
  return jsonResponse({
    ok: true,
    message: "Rapid Ads bot successfully connected to the Worker."
  });
      }

      if (path === "/monetag-cooldown-start" && request.method === "POST") {
        return await handleMonetagCooldown(request, env);
      }

      if (path === "/monetag-register" && request.method === "POST") {
        return await handleMonetagRegister(request, env);
      }

      if (path === "/monetag-popup-prepare" && request.method === "POST") {
        return await handleMonetagPopupPrepare(request, env);
      }

      if (path === "/monetag-postback" && request.method === "GET") {
        return await handleMonetagPostback(request, env);
      }

      if (path === "/referral-payout" && request.method === "POST") {
        return await handleReferralPayout(request, env);
      }

      if (path === "/litebits-callback" && request.method === "POST") {
        return await handleLiteBitsCallback(request, env);
       }

      if (path === "/offerwall-link" && request.method === "POST") {
        return await handleOfferwallLink(request, env);
      }

      if (path === "/offerwall-history" && request.method === "POST") {
        return await handleOfferwallHistory(request, env);
      }

      if (path === "/offerwall-postback" && request.method === "GET") {
        return await handleOfferwallPostback(request, env);
      }

      if (path === "/tasqo-link" && request.method === "POST") {
        return await handleTasqoLink(request, env);
      }

      if (path === "/tasqo-history" && request.method === "POST") {
        return await handleTasqoHistory(request, env);
      }

      if (path === "/tasqo-postback" && request.method === "GET") {
        return await handleTasqoPostback(request, env);
      }

      if (path === "/admin/tasqo-settlement" && request.method === "POST") {
        return await handleAdminTasqoSettlement(request, env);
      }

      if (path === "/daily-bonus-claim" && request.method === "POST") {
  return await handleDailyBonusClaim(request, env);
}

      if (path === "/daily-bonus-access" && request.method === "POST") {
  return await handleDailyBonusAccess(request, env);
      }

if (path === "/daily-bonus-challenge" && request.method === "POST") {
  return await handleDailyBonusChallenge(request, env);
}

if (path === "/daily-bonus-status" && request.method === "POST") {
  return await handleDailyBonusStatus(request, env);
}

      if (path === "/admin/device-binding-reset" && request.method === "POST") {
        return await handleDeviceBindingReset(request, env);
      }

      if (path === "/admin/monetag-revenue-import" && request.method === "POST") {
        return await handleMonetagRevenueImport(request, env);
      }

      if (path === "/admin/dashboard" && request.method === "POST") {
        return await handleAdminDashboard(request, env);
      }

      if (path === "/payment-history" && request.method === "POST") {
        return await handlePaymentHistory(request, env);
      }

      if (path === "/payment-status" && request.method === "POST") {
        return await handlePaymentStatus(request, env);
      }

      return jsonResponse({
        ok: false,
        error: "Route not found."
      }, 404);

    } catch (error) {
      console.error("Worker error:", error);

      if (error instanceof DeviceAdminError) {
        return jsonResponse({
          ok: false,
          error: error.message
        }, 403);
      }
      if (error instanceof DeviceBindingError) {
        return jsonResponse({
          ok: false,
          code: "DEVICE_MISMATCH",
          error: error.message,
          message: error.message
        }, 403);
      }
      if (error instanceof IpAccessDeniedError) {
        return jsonResponse({
          ok: false,
          code: "IP_ACCESS_RESTRICTED",
          error: error.message
        }, 403);
      }
      if (error instanceof IpVerificationUnavailableError) {
        return jsonResponse({
          ok: false,
          code: "IP_VERIFICATION_UNAVAILABLE",
          error: error.message
        }, 503);
      }

      return jsonResponse({
        ok: false,
        error: "Internal server error."
      }, 500);
    }
  },

  async scheduled(controller, env, ctx) {
    const db = getDatabase(env);
    const now = unixTime();

    const result = await db.prepare(`
      UPDATE referral_rewards
      SET status = 'FAILED',
          updated_at = ?
      WHERE status = 'UNKNOWN'
        AND updated_at <= ?
    `).bind(
      now,
      now - 30
    ).run();

    console.log(
      "Referral expiry recovery completed:",
      result.meta?.changes || 0,
      "rewards marked FAILED."
    );
  }
};

export class ReferralExpiry {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request) {
    if (request.method !== "POST") {
      return new Response("Method not allowed", { status: 405 });
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return new Response("Invalid JSON", { status: 400 });
    }

    const rewardId = String(body.reward_id || "");

    if (!/^refreward_[a-zA-Z0-9_-]{1,150}$/.test(rewardId)) {
      return new Response("Invalid reward ID", { status: 400 });
    }

    const deadline = Number(body.deadline);

    if (!Number.isSafeInteger(deadline) || deadline <= 0) {
      return new Response("Invalid deadline", { status: 400 });
    }

    await this.state.storage.put("reward_id", rewardId);
    await this.state.storage.put("deadline", deadline);

    await this.state.storage.setAlarm(deadline * 1000);

    return Response.json({
      ok: true,
      scheduled: true,
      deadline
    });
  }

  async alarm() {
    const rewardId = await this.state.storage.get("reward_id");
    const deadline = await this.state.storage.get("deadline");

    if (!rewardId || !deadline) {
      return;
    }

    const now = Math.floor(Date.now() / 1000);

    if (now < deadline) {
      await this.state.storage.setAlarm(deadline * 1000);
      return;
    }

    const db = this.env.RAPID_ADS_DB;

    if (!db) {
      throw new Error("RAPID_ADS_DB binding is missing.");
    }

            await db.prepare(`
      UPDATE referral_rewards
      SET status = 'FAILED',
          updated_at = ?
      WHERE id = ?
        AND status = 'UNKNOWN'
        AND updated_at <= ?
    `).bind(
      now,
      rewardId,
      now - 30
    ).run();

    await this.state.storage.deleteAll();
  }
}

async function triggerAutomaticReferralPayout(rewardId, env) {
  // Reuse the existing authenticated, single-attempt payout handler.
  // The signature is generated inside the Worker and never exposed to clients.
  const secret = env.REFERRAL_PAYOUT_SECRET;

  if (!secret) {
    console.error(
      "Automatic referral payout skipped: REFERRAL_PAYOUT_SECRET is not configured.",
      rewardId
    );
    return {
      ok: false,
      status: "PENDING",
      reason: "REFERRAL_PAYOUT_SECRET_MISSING"
    };
  }

  const timestamp = String(unixTime());
  const message = `${timestamp}.${rewardId}`;
  const signature = bytesToHex(
    await hmacSha256(
      new TextEncoder().encode(secret),
      message
    )
  );

  const internalRequest = new Request(
    "https://rapid-ads.internal/referral-payout",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-RapidAds-Timestamp": timestamp,
        "X-RapidAds-Signature": signature
      },
      body: JSON.stringify({ reward_id: rewardId })
    }
  );

  const response = await handleReferralPayout(internalRequest, env);
  let result = null;

  try {
    result = await response.json();
  } catch {
    result = null;
  }

  console.log(
    "Automatic referral payout result:",
    rewardId,
    result?.status || response.status
  );

  return result || {
    ok: false,
    status: "UNKNOWN",
    reason: "EMPTY_PAYOUT_RESPONSE"
  };
}

async function verifyReferralPayoutSignature(
  request,
  rewardId,
  env
) {
  const secret = env.REFERRAL_PAYOUT_SECRET;

  if (!secret) {
    throw new Error(
      "Referral payout secret is not configured."
    );
  }

  const timestamp =
    request.headers.get("X-RapidAds-Timestamp") || "";

  const receivedSignature =
    request.headers.get("X-RapidAds-Signature") || "";

  if (!/^\d{10}$/.test(timestamp)) {
    throw new Error("Invalid request timestamp.");
  }

  if (
    Math.abs(unixTime() - Number(timestamp)) > 300
  ) {
    throw new Error("Request has expired.");
  }

  if (!/^[a-f0-9]{64}$/i.test(receivedSignature)) {
    throw new Error("Invalid request signature.");
  }

  if (
    !/^refreward_[a-zA-Z0-9_-]{1,150}$/.test(rewardId)
  ) {
    throw new Error("Invalid referral reward ID.");
  }

  const message = `${timestamp}.${rewardId}`;

  const expectedSignature = bytesToHex(
    await hmacSha256(
      new TextEncoder().encode(secret),
      message
    )
  );

  if (
    !timingSafeEqual(
      expectedSignature.toLowerCase(),
      receivedSignature.toLowerCase()
    )
  ) {
    throw new Error("Referral payout authentication failed.");
  }

  return true;
}

async function scheduleReferralExpiry(env, rewardId, unknownAt) {
  const namespace = env.REFERRAL_EXPIRY;

  if (!namespace) {
    throw new Error("REFERRAL_EXPIRY binding is missing.");
  }

  const id = namespace.idFromName(rewardId);
  const stub = namespace.get(id);

  const response = await stub.fetch(
    "https://referral-expiry.internal/schedule",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        reward_id: rewardId,
        deadline: unknownAt + 30
      })
    }
  );

  if (!response.ok) {
    throw new Error("Failed to schedule referral expiry.");
  }

  return await response.json();
}

async function sendReferralPaymentTelegramNotification(
  env,
  referrerTelegramId,
  amountUnits,
  currency,
  rewardId
) {
  const botToken = env.TELEGRAM_BOT_TOKEN;
  const chatId = String(referrerTelegramId || "").trim();

  if (!botToken || !/^\d+$/.test(chatId)) {
    console.error(
      "Referral payment notification skipped: Telegram bot token or referrer chat ID is unavailable.",
      rewardId
    );
    return false;
  }

  const amount = (Number(amountUnits) / CONFIG.REWARD_UNITS_PER_USDT).toFixed(6);
  const message = [
    "🎉 <b>Referral Reward Paid Successfully!</b>",
    "",
    "Great news! Your referral reward has been sent successfully.",
    "",
    `💰 <b>Amount:</b> ${amount} ${currency}`,
    "💳 <b>Payment Method:</b> FaucetPay",
    "✅ <b>Status:</b> PAID",
    "",
    "Thank you for inviting people to Rapid Ads! 🚀",
    "Keep referring and earning!"
  ].join("\n");

  try {
    const response = await fetch(
      `https://api.telegram.org/bot${botToken}/sendMessage`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: chatId,
          text: message,
          parse_mode: "HTML",
          disable_web_page_preview: true
        }),
        signal: AbortSignal.timeout(8000)
      }
    );

    const result = await response.json().catch(() => null);

    if (!response.ok || result?.ok !== true) {
      console.error(
        "Referral payment succeeded, but Telegram notification failed.",
        rewardId,
        response.status,
        result?.description || "Telegram API error"
      );
      return false;
    }

    console.log("Referral payment Telegram notification sent.", rewardId);
    return true;
  } catch (error) {
    console.error(
      "Referral payment succeeded, but Telegram notification could not be delivered.",
      rewardId,
      error
    );
    return false;
  }
}

async function handleReferralPayout(request, env) {
  let rewardId = "";

  try {
    if (!CONFIG.PAYOUTS_ENABLED) {
      return jsonResponse({
        ok: false,
        status: "DISABLED",
        message: "Payouts are disabled."
      }, 403);
    }

    if (!env.FAUCETPAY_API_KEY) {
      return jsonResponse({
        ok: false,
        status: "FAILED",
        error: "FaucetPay API key is not configured."
      }, 503);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return jsonResponse({
        ok: false,
        error: "Invalid JSON request."
      }, 400);
    }

    rewardId = String(body?.reward_id || "").trim();

    // Authenticate this exact reward ID.
    await verifyReferralPayoutSignature(
      request,
      rewardId,
      env
    );

    const db = getDatabase(env);

    const reward = await db.prepare(`
      SELECT
        id,
        referral_id,
        referrer_telegram_id,
        referred_telegram_id,
        faucetpay_email,
        amount_units,
        currency,
        status,
        idempotency_key
      FROM referral_rewards
      WHERE id = ?
    `).bind(rewardId).first();

    if (!reward) {
      return jsonResponse({
        ok: false,
        status: "NOT_FOUND",
        error: "Referral reward not found."
      }, 404);
    }

    if (reward.status !== "PENDING") {
      return jsonResponse({
        ok: false,
        status: reward.status,
        message: "This reward is not eligible for another payout attempt."
      }, 409);
    }

    const email = String(
      reward.faucetpay_email || ""
    ).trim().toLowerCase();

    const amountUnits = Number(reward.amount_units);
    const currency = String(reward.currency || "").toUpperCase();
    const idempotencyKey = String(
      reward.idempotency_key || ""
    );

    if (
      !email ||
      !Number.isSafeInteger(amountUnits) ||
      amountUnits <= 0 ||
      currency !== "USDT" ||
      !idempotencyKey
    ) {
      return jsonResponse({
        ok: false,
        status: "FAILED",
        error: "Invalid referral reward payment details."
      }, 400);
    }

    const now = unixTime();

    // Atomically claim the single permitted payout attempt.
    const claim = await db.prepare(`
      UPDATE referral_rewards
      SET status = 'PROCESSING',
          updated_at = ?
      WHERE id = ?
        AND status = 'PENDING'
    `).bind(now, rewardId).run();

    if (Number(claim.meta?.changes || 0) !== 1) {
      const current = await db.prepare(`
        SELECT status
        FROM referral_rewards
        WHERE id = ?
      `).bind(rewardId).first();

      return jsonResponse({
        ok: false,
        status: current?.status || "NOT_FOUND",
        message: "The reward could not be claimed. No payment was sent."
      }, 409);
    }

    // Exactly one outbound request. Never retry this reward.
    let response;

    try {
      response = await fetch(
        `${CONFIG.FAUCETPAY_API_BASE}/send`,
        {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${env.FAUCETPAY_API_KEY}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            idempotency_key: idempotencyKey,
            to: email,
            amount: amountUnits,
            currency
          }),
          signal: AbortSignal.timeout(15000)
        }
      );
    } catch (error) {
  console.error("Referral FaucetPay request error:", error);

  const unknownAt = unixTime();

  await db.prepare(`
    UPDATE referral_rewards
    SET status = 'UNKNOWN',
        updated_at = ?
    WHERE id = ?
      AND status = 'PROCESSING'
  `).bind(unknownAt, rewardId).run();

  try {
    await scheduleReferralExpiry(env, rewardId, unknownAt);
  } catch (expiryError) {
    console.error("Referral expiry scheduling error:", expiryError);
  }

  return jsonResponse({
    ok: false,
    status: "UNKNOWN",
    message: "The payment outcome is uncertain. No retry will be attempted."
  }, 202);
}

    let result = null;

    try {
      result = await response.json();
    } catch {
      result = null;
    }

    if (
      response.ok &&
      result?.success === true &&
      result.data?.payout_id
    ) {
      const payoutId = String(result.data.payout_id);

      const update = await db.prepare(`
        UPDATE referral_rewards
        SET status = 'PAID',
            faucetpay_reference = ?,
            updated_at = ?
        WHERE id = ?
          AND status = 'PROCESSING'
      `).bind(
        payoutId,
        unixTime(),
        rewardId
      ).run();

      if (Number(update.meta?.changes || 0) !== 1) {
        console.error(
          "FaucetPay confirmed referral payment, but D1 did not record PAID.",
          rewardId,
          payoutId
        );

        return jsonResponse({
       ok: false,
       status: "PROCESSING",
       message: "FaucetPay confirmed payment, but its result was not recorded in D1. Manual reconciliation is required. No retry will be attempted."
       }, 202);
     }

      // Notify the referrer only after D1 confirms the reward is PAID.
      // Telegram delivery is best-effort and never changes payment status.
      await sendReferralPaymentTelegramNotification(
        env,
        reward.referrer_telegram_id,
        amountUnits,
        currency,
        rewardId
      );

      return jsonResponse({
        ok: true,
        status: "PAID",
        reward_id: rewardId,
        payout_id: payoutId
      });
    }

    // An explicit API rejection is treated as a definitive failure.
    // Other responses may have an uncertain outcome.
    const definitiveFailure =
      response.status >= 400 &&
      response.status < 500 &&
      result?.success === false;

    const finalStatus = definitiveFailure ? "FAILED" : "UNKNOWN";
const finalUpdatedAt = unixTime();

await db.prepare(`
  UPDATE referral_rewards
  SET status = ?,
      updated_at = ?
  WHERE id = ?
    AND status = 'PROCESSING'
`).bind(finalStatus, finalUpdatedAt, rewardId).run();

if (finalStatus === "UNKNOWN") {
  try {
    await scheduleReferralExpiry(
      env,
      rewardId,
      finalUpdatedAt
    );
  } catch (expiryError) {
    console.error("Referral expiry scheduling error:", expiryError);
  }
}

    return jsonResponse({
      ok: false,
      status: finalStatus,
      message: definitiveFailure
        ? "FaucetPay rejected the payment. This reward will not be retried."
        : "The payment outcome is uncertain. Reconciliation is required; no retry will be attempted."
    }, definitiveFailure ? 200 : 202);

  } catch (error) {
    console.error("Referral payout error:", error);

    return jsonResponse({
      ok: false,
      error: "Referral payout processing failed."
    }, 401);
  }
}

// ============================================================
// RESPONSE HELPERS
// ============================================================

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization",
    "Content-Type": "application/json"
  };
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: corsHeaders()
  });
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function unixTime() {
  return Math.floor(Date.now() / 1000);
}

function utcDayStart() {
  return Math.floor(unixTime() / 86400) * 86400;
}

function utcDateKey() {
  return new Date().toISOString().slice(0, 10);
}

function randomId(prefix = "ra") {
  return prefix + "_" + crypto.randomUUID();
}

async function recordReferralAdCompletion(
  db,
  telegramId,
  sessionId,
  env
) {
  const referredId = String(telegramId);
  const monetagSessionId = String(sessionId);

  // Find the referred user's pending referral.
  const referral = await db.prepare(`
    SELECT
      r.id,
      r.referrer_telegram_id,
      u.faucetpay_email
    FROM referrals r
    JOIN users u
      ON u.telegram_id = r.referrer_telegram_id
    WHERE r.referred_telegram_id = ?
      AND r.status = 'PENDING'
  `).bind(referredId).first();

  if (!referral) {
    return {
      counted: false,
      qualified: false,
      reward_created: false,
      reason: "NO_PENDING_REFERRAL"
    };
  }

  // Record this Monetag session only once.
  const completion = await db.prepare(`
    INSERT INTO referral_ad_completions (
      id,
      referral_id,
      referred_telegram_id,
      monetag_session_id,
      created_at
    )
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(monetag_session_id) DO NOTHING
  `).bind(
    randomId("refcomp"),
    referral.id,
    referredId,
    monetagSessionId,
    unixTime()
  ).run();

  const counted =
    Number(completion.meta?.changes || 0) === 1;

  // Count all unique recorded completions for this referral.
  const totals = await db.prepare(`
    SELECT COUNT(*) AS completion_count
    FROM referral_ad_completions
    WHERE referral_id = ?
  `).bind(referral.id).first();

  const completionCount =
    Number(totals?.completion_count || 0);

  // Five verified completions are required.
  if (completionCount < 5) {
    return {
      counted,
      qualified: false,
      reward_created: false,
      completion_count: completionCount,
      required_completions: 5
    };
  }

  // A registered FaucetPay email is required for the referrer.
  const faucetpayEmail = String(
    referral.faucetpay_email || ""
  ).trim().toLowerCase();

  if (!faucetpayEmail) {
    return {
      counted,
      qualified: false,
      reward_created: false,
      completion_count: completionCount,
      reason: "REFERRER_FAUCETPAY_EMAIL_MISSING"
    };
  }

  const now = unixTime();

  // The reward is 0.001 USDT.
  // 1 USDT = 100,000,000 units.
  const rewardUnits = 100000;

  const rewardId = randomId("refreward");
  const idempotencyKey =
    `rapid-ads-referral-${referral.id}`;

  // Qualify the referral and create its reward record.
  // D1 batch executes these statements transactionally.
  const results = await db.batch([
    db.prepare(`
      UPDATE referrals
      SET status = 'QUALIFIED',
          qualified_at = COALESCE(qualified_at, ?)
      WHERE id = ?
        AND status = 'PENDING'
        AND (
          SELECT COUNT(*)
          FROM referral_ad_completions
          WHERE referral_id = ?
        ) >= 5
    `).bind(
      now,
      referral.id,
      referral.id
    ),

    db.prepare(`
      INSERT INTO referral_rewards (
        id,
        referral_id,
        referrer_telegram_id,
        referred_telegram_id,
        faucetpay_email,
        amount_units,
        currency,
        status,
        idempotency_key,
        created_at,
        updated_at
      )
      SELECT
        ?,
        r.id,
        r.referrer_telegram_id,
        r.referred_telegram_id,
        ?,
        ?,
        'USDT',
        'PENDING',
        ?,
        ?,
        ?
      FROM referrals r
      WHERE r.id = ?
        AND r.status = 'QUALIFIED'
      ON CONFLICT(referral_id) DO NOTHING
    `).bind(
      rewardId,
      faucetpayEmail,
      rewardUnits,
      idempotencyKey,
      now,
      now,
      referral.id
    )
  ]);

  const rewardCreated =
    Number(results[1]?.meta?.changes || 0) === 1;

  // Only the request that actually inserts a brand-new reward may trigger
  // an automatic payout. Existing rewards are never retried here.
  let payoutResult = null;

  if (rewardCreated) {
    try {
      payoutResult = await triggerAutomaticReferralPayout(
        rewardId,
        env
      );
    } catch (error) {
      // Keep the reward record intact if the internal trigger itself fails.
      // Do not retry automatically on later postbacks.
      console.error(
        "Automatic referral payout trigger failed:",
        rewardId,
        error
      );
      payoutResult = {
        ok: false,
        status: "PENDING",
        reason: "AUTOMATIC_TRIGGER_ERROR"
      };
    }
  }

  return {
    counted,
    qualified: true,
    reward_created: rewardCreated,
    completion_count: completionCount,
    required_completions: 5,
    reward_amount_units: rewardUnits,
    reward_currency: "USDT",
    reward_status: payoutResult?.status || "PENDING",
    payout_result: payoutResult
  };
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }

  if (a.length !== b.length) {
    return false;
  }

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

// ============================================================
// CRYPTOGRAPHIC HELPERS
// ============================================================

async function hmacSha256(key, message) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    {
      name: "HMAC",
      hash: "SHA-256"
    },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    new TextEncoder().encode(message)
  );

  return new Uint8Array(signature);
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function verifyTurnstileToken(token, env) {
  if (
    !token ||
    typeof token !== "string" ||
    token.length > 2048
  ) {
    throw new Error("Please complete the security verification.");
  }

  const secret = env.TURNSTILE_SECRET_KEY;

  if (!secret) {
    throw new Error("Turnstile is not configured.");
  }

  const formData = new FormData();
  formData.append("secret", secret);
  formData.append("response", token);

    const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);

  let response;

  try {
    response = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        body: formData,
        signal: controller.signal
      }
    );
  } catch (error) {
    throw new Error(
      "Security verification is temporarily unavailable. Please try again."
    );
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) {
    throw new Error("Security verification is temporarily unavailable.");
  }

  let result;

try {
  result = await response.json();
} catch (error) {
  throw new Error(
    "Security verification is temporarily unavailable. Please try again."
  );
}

  if (
    result.success !== true ||
    result.hostname !== "divine-waterfall-8299.godwinjohn451.workers.dev" ||
    result.action !== "rapid_ads_registration"
  ) {
    throw new Error("Security verification failed. Please try again.");
  }

  return true;
}
// ============================================================
// TELEGRAM AUTHENTICATION
// ============================================================

async function verifyTelegramInitData(initData, botToken) {
  if (!initData || !botToken) {
    throw new Error("Telegram authentication data is missing.");
  }

  const params = new URLSearchParams(initData);
  const receivedHash = params.get("hash");

  if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
    throw new Error("Invalid Telegram authentication hash.");
  }

  params.delete("hash");

  const entries = Array.from(params.entries())
    .sort(([a], [b]) => a.localeCompare(b));

  const dataCheckString = entries
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secretKey = await hmacSha256(
    new TextEncoder().encode("WebAppData"),
    botToken
  );

  const calculatedHash = bytesToHex(
    await hmacSha256(secretKey, dataCheckString)
  );

  if (!timingSafeEqual(
    calculatedHash.toLowerCase(),
    receivedHash.toLowerCase()
  )) {
    throw new Error("Telegram authentication failed.");
  }

  const authDate = Number(params.get("auth_date"));
  const now = unixTime();

  if (
    !Number.isFinite(authDate) ||
    authDate > now + 60 ||
    now - authDate > CONFIG.TELEGRAM_AUTH_MAX_AGE
  ) {
    throw new Error("Telegram session has expired. Reopen the Mini App.");
  }

  let user;

  try {
    user = JSON.parse(params.get("user") || "null");
  } catch {
    throw new Error("Invalid Telegram user information.");
  }

  if (!user || !Number.isSafeInteger(user.id) || user.id <= 0) {
    throw new Error("Invalid Telegram user ID.");
  }

  return {
    id: String(user.id),
    first_name: String(user.first_name || ""),
    username: String(user.username || "")
  };
}

// ============================================================
// DATABASE AND AUTHENTICATED REQUESTS
// ============================================================

function getDatabase(env) {
  if (!env.RAPID_ADS_DB) {
    throw new Error("RAPID_ADS_DB database binding is missing.");
  }

  return env.RAPID_ADS_DB;
}

async function verifyDeviceBinding(db, telegramId, installationId) {
  const validId = typeof installationId === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(installationId);

  if (!validId) {
    throw new DeviceBindingError();
  }

  await db.prepare(`
    INSERT OR IGNORE INTO device_bindings
      (telegram_id, installation_id, created_at, updated_at)
    VALUES (?, ?, ?, ?)
  `).bind(
    telegramId,
    installationId.toLowerCase(),
    unixTime(),
    unixTime()
  ).run();

  // One Telegram account may own multiple installation IDs, but each
  // installation ID remains globally bound to only one Telegram account.
  const installationBinding = await db.prepare(`
    SELECT telegram_id
    FROM device_bindings
    WHERE installation_id = ?
  `).bind(installationId.toLowerCase()).first();

  if (!installationBinding || installationBinding.telegram_id !== telegramId) {
    throw new DeviceBindingError();
  }
}

async function authenticateRequest(request, env) {
  const body = await readJson(request);

  if (!body || typeof body.initData !== "string") {
    throw new Error("Telegram initData is required.");
  }

  const user = await verifyTelegramInitData(
    body.initData,
    env.TELEGRAM_BOT_TOKEN
  );

  await verifyDeviceBinding(
    getDatabase(env),
    user.id,
    body.installation_id
  );

  return { body, user };
}

async function requireExistingAdminDeviceBinding(db, adminId, installationId) {
  const validId = typeof installationId === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(installationId);

  if (!validId) {
    throw new DeviceBindingError();
  }

  const normalizedId = installationId.toLowerCase();

  const installationBinding = await db.prepare(`
    SELECT telegram_id
    FROM device_bindings
    WHERE installation_id = ?
  `).bind(normalizedId).first();

  if (!installationBinding || installationBinding.telegram_id !== adminId) {
    throw new DeviceBindingError();
  }
}

async function handleDeviceBindingReset(request, env) {
  const body = await readJson(request);

  if (!body || typeof body.initData !== "string") {
    return jsonResponse({ ok: false, error: "Administrator Telegram session is required." }, 401);
  }

  let admin;
  try {
    admin = await verifyTelegramInitData(body.initData, env.TELEGRAM_BOT_TOKEN);
  } catch {
    return jsonResponse({ ok: false, error: "Administrator Telegram authentication failed or expired." }, 401);
  }

  const allowedAdmins = String(env.DEVICE_ADMIN_IDS || "")
    .split(",")
    .map(id => id.trim())
    .filter(Boolean);

  if (!allowedAdmins.includes(admin.id)) {
    throw new DeviceAdminError();
  }

  const db = getDatabase(env);

  // Require the administrator's own installation to be registered.
  await requireExistingAdminDeviceBinding(
    db,
    admin.id,
    body.installation_id
  );

  const targetId = String(body.target_telegram_id || "").trim();
  const reason = typeof body.reason === "string" ? body.reason.trim() : "";

  if (!/^[1-9]\d{0,19}$/.test(targetId) || !Number.isSafeInteger(Number(targetId)) || Number(targetId) <= 0) {
    return jsonResponse({ ok: false, error: "A valid target Telegram ID is required." }, 400);
  }

  if (!reason || reason.length > 500) {
    return jsonResponse({ ok: false, error: "A recovery reason is required (maximum 500 characters)." }, 400);
  }

  const now = unixTime();

  // Audit and deletion execute together in one D1 transaction.
  const results = await db.batch([
    db.prepare(`
      INSERT INTO device_binding_audit
        (admin_telegram_id, target_telegram_id, previous_installation_id, reason, created_at)
      SELECT ?, telegram_id, installation_id, ?, ?
      FROM device_bindings
      WHERE telegram_id = ?
    `).bind(admin.id, reason, now, targetId),

    db.prepare(`
      DELETE FROM device_bindings
      WHERE telegram_id = ?
    `).bind(targetId)
  ]);

  const audited = Number(results?.[0]?.meta?.changes || 0);
  const deleted = Number(results?.[1]?.meta?.changes || 0);

  if (deleted === 0 || audited !== deleted) {
    return jsonResponse({
      ok: false,
      error: "No device binding was found for that Telegram account, or the audit count did not match."
    }, 404);
  }

  return jsonResponse({
    ok: true,
    message: "Device bindings reset successfully. The account can register installations again on its next authenticated request.",
    target_telegram_id: targetId,
    installations_reset: deleted,
    audit_records_created: audited,
    audit_recorded: true
  });
}

// ============================================================
// ADMIN: MONETAG REVENUE CSV IMPORT
// ============================================================

function parseSemicolonCsv(input) {
  const rows = [];
  let row = [];
  let field = "";
  let quoted = false;

  for (let i = 0; i < input.length; i++) {
    const char = input[i];

    if (quoted) {
      if (char === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          quoted = false;
        }
      } else {
        field += char;
      }
      continue;
    }

    if (char === '"' && field.length === 0) {
      quoted = true;
    } else if (char === ";") {
      row.push(field.trim());
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && input[i + 1] === "\n") i++;

      row.push(field.trim());
      field = "";

      if (row.some(value => value !== "")) {
        rows.push(row);
      }

      row = [];
    } else {
      field += char;
    }
  }

  if (quoted) {
    throw new Error("The CSV contains an unclosed quoted field.");
  }

  row.push(field.trim());

  if (row.some(value => value !== "")) {
    rows.push(row);
  }

  return rows;
}

function parseMonetagNumber(value, fieldName, allowCurrencySymbol = false) {
  let normalized = String(value ?? "").trim();

  if (allowCurrencySymbol) {
    normalized = normalized.replace(/^\$/, "");
  }

  if (!/^\d+(?:\.\d+)?$/.test(normalized)) {
    throw new Error(`Invalid ${fieldName} value: ${value}`);
  }

  const number = Number(normalized);

  if (!Number.isFinite(number) || number < 0) {
    throw new Error(`Invalid ${fieldName} value: ${value}`);
  }

  return number;
}

function isValidMonetagDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return false;
  }

  const date = new Date(`${value}T00:00:00Z`);

  return !Number.isNaN(date.getTime()) &&
    date.toISOString().slice(0, 10) === value;
}

async function handleMonetagRevenueImport(request, env) {
  const body = await readJson(request);

  if (!body || typeof body.initData !== "string") {
    return jsonResponse({
      ok: false,
      error: "Administrator Telegram session is required."
    }, 401);
  }

  let admin;

  try {
    admin = await verifyTelegramInitData(
      body.initData,
      env.TELEGRAM_BOT_TOKEN
    );
  } catch {
    return jsonResponse({
      ok: false,
      error: "Administrator Telegram authentication failed or expired."
    }, 401);
  }

  const allowedAdmins = String(env.DEVICE_ADMIN_IDS || "")
    .split(",")
    .map(id => id.trim())
    .filter(Boolean);

  if (!allowedAdmins.includes(admin.id)) {
    throw new DeviceAdminError();
  }

  const db = getDatabase(env);

  await requireExistingAdminDeviceBinding(
    db,
    admin.id,
    body.installation_id
  );

  if (typeof body.csv !== "string" || !body.csv.trim()) {
    return jsonResponse({
      ok: false,
      error: "Monetag CSV content is required."
    }, 400);
  }

  if (body.csv.length > 1024 * 1024) {
    return jsonResponse({
      ok: false,
      error: "CSV file is too large. Maximum size is 1 MB."
    }, 413);
  }

  let rows;

  try {
    rows = parseSemicolonCsv(
      body.csv.replace(/^\uFEFF/, "")
    );
  } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message
    }, 400);
  }

  if (rows.length < 2) {
    return jsonResponse({
      ok: false,
      error: "The CSV must contain a header and at least one data row."
    }, 400);
  }

  const headers = rows[0].map(value =>
    value.trim().toLowerCase()
  );

  const dateIndex = headers.indexOf("date");
  const impressionsIndex = headers.indexOf("impressions");
  const profitIndex = headers.indexOf("profit");
  const cpmIndex = headers.indexOf("cpm");

  if (
    dateIndex === -1 ||
    impressionsIndex === -1 ||
    profitIndex === -1 ||
    cpmIndex === -1
  ) {
    return jsonResponse({
      ok: false,
      error: "CSV headers must include Date, Impressions, Profit and CPM."
    }, 400);
  }

  const dataRows = rows.slice(1);

  if (dataRows.length > 500) {
    return jsonResponse({
      ok: false,
      error: "Too many CSV rows. Maximum is 500 data rows per import."
    }, 400);
  }

  const records = [];
  let skippedSummaryRows = 0;

  try {
    for (let i = 0; i < dataRows.length; i++) {
      const row = dataRows[i];

      const date = String(row[dateIndex] ?? "").trim();

      if (
        !date ||
        /^(total|summary)$/i.test(date)
      ) {
        skippedSummaryRows++;
        continue;
      }

      if (
        row.length <= Math.max(
          dateIndex,
          impressionsIndex,
          profitIndex,
          cpmIndex
        )
      ) {
        throw new Error(`CSV row ${i + 2} is incomplete.`);
      }

      if (!isValidMonetagDate(date)) {
        throw new Error(`Invalid date on CSV row ${i + 2}: ${date}`);
      }

      const impressions = parseMonetagNumber(
        row[impressionsIndex],
        "impressions"
      );

      if (!Number.isSafeInteger(impressions)) {
        throw new Error(`Impressions must be a whole number on row ${i + 2}.`);
      }

      const profit = parseMonetagNumber(
        row[profitIndex],
        "profit",
        true
      );

      const cpm = parseMonetagNumber(
        row[cpmIndex],
        "CPM"
      );

      records.push({
        date,
        impressions,
        profit,
        cpm
      });
    }
  } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message
    }, 400);
  }

  if (records.length === 0) {
    return jsonResponse({
      ok: false,
      error: "No valid daily revenue records were found."
    }, 400);
  }

  // Reject duplicate dates within one CSV to avoid ambiguous imports.
  const dates = records.map(record => record.date);

  if (new Set(dates).size !== dates.length) {
    return jsonResponse({
      ok: false,
      error: "The CSV contains duplicate dates. Please check the export."
    }, 400);
  }

  const now = unixTime();

  const statements = records.map(record =>
    db.prepare(`
      INSERT INTO monetag_revenue_daily
        (report_date, currency, impressions, profit, cpm, imported_at)
      VALUES (?, 'USD', ?, ?, ?, ?)
      ON CONFLICT(report_date, currency) DO UPDATE SET
        impressions = excluded.impressions,
        profit = excluded.profit,
        cpm = excluded.cpm,
        imported_at = excluded.imported_at
    `).bind(
      record.date,
      record.impressions,
      record.profit,
      record.cpm,
      now
    )
  );

  try {
    await db.batch(statements);
  } catch {
    return jsonResponse({
      ok: false,
      error: "The revenue import could not be saved. Please try again."
    }, 500);
  }

  const totalImpressions = records.reduce(
    (sum, record) => sum + record.impressions,
    0
  );

  const totalProfit = records.reduce(
    (sum, record) => sum + record.profit,
    0
  );

  const sortedDates = dates.slice().sort();

  return jsonResponse({
    ok: true,
    message: "Monetag revenue CSV imported successfully.",
    currency: "USD",
    imported_records: records.length,
    skipped_summary_rows: skippedSummaryRows,
    first_report_date: sortedDates[0],
    last_report_date: sortedDates[sortedDates.length - 1],
    total_impressions: totalImpressions,
    total_profit: Number(totalProfit.toFixed(8))
  });
}

// ============================================================
// ============================================================
// OFFERWALL.GG — SIGNED WALL LINKS, CONVERSION LEDGER, POSTBACKS
// Rewards remain pending until provider funds are actually received.
// No FaucetPay payment is attempted by this integration stage.
// ============================================================

const OFFERWALL_POINTS_PER_USD = 700;
const OFFERWALL_POINTS_PER_USDT = 1000;

function parseOfferwallPoints(rawAmount) {
  if (typeof rawAmount !== "string" || rawAmount.length > 32) return null;
  const match = rawAmount.match(/^(-?)(0|[1-9]\d{0,8})(?:\.(\d{1,4}))?$/);
  if (!match) return null;

  const sign = match[1] === "-" ? -1 : 1;
  const whole = Number(match[2]);
  const fraction = Number(String(match[3] || "").padEnd(4, "0"));
  const scaled = whole * 10000 + fraction;

  if (!Number.isSafeInteger(scaled) || scaled <= 0 || scaled > 10000000000000) {
    return null;
  }

  return { sign, pointsScaled: scaled };
}

async function handleOfferwallLink(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);

    const registeredUser = await getRegisteredUser(db, user.id);
    if (!registeredUser || !validFaucetPayEmail(registeredUser.faucetpay_email)) {
      return jsonResponse({
        ok: false,
        error: "Register your FaucetPay email before opening Offerwall Rewards."
      }, 403);
    }

    const publicKey = String(env.OFFERWALL_PUBLIC_KEY || CONFIG.OFFERWALL_PUBLIC_KEY || "").trim();
    const secret = String(env.OFFERWALL_SECRET || "");
    if (!/^[a-f0-9]{32}$/i.test(publicKey) || !secret) {
      console.error("Offerwall configuration is incomplete.");
      return jsonResponse({
        ok: false,
        error: "Offerwall is being configured. Please try again later."
      }, 503);
    }

    // Offerwall.GG requires sorted appId/userId parameters for the
    // signed-link HMAC. The secret never reaches the browser.
    const signedParams = [
      ["appId", publicKey],
      ["userId", user.id]
    ].sort(([a], [b]) => a.localeCompare(b));
    const canonical = signedParams
      .map(([key, value]) => `${key}=${encodeURIComponent(value)}`)
      .join("&");
    const signature = bytesToHex(await hmacSha256(
      new TextEncoder().encode(secret),
      canonical
    ));

    const wallUrl = `https://offerwall.gg/wall/${publicKey}?userId=${encodeURIComponent(user.id)}&signature=${signature}`;

    return jsonResponse({ ok: true, wall_url: wallUrl });
  } catch (error) {
    console.error("Offerwall link error:", error);
    return jsonResponse({
      ok: false,
      error: error.message || "Unable to open Offerwall right now."
    }, 400);
  }
}

async function handleOfferwallHistory(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);

    const rows = await db.prepare(`
      SELECT
        transaction_id,
        points_scaled,
        reward_units,
        provider_status,
        settlement_status,
        created_at,
        updated_at
      FROM offerwall_conversions
      WHERE telegram_id = ?
      ORDER BY created_at DESC
      LIMIT 20
    `).bind(user.id).all();

    return jsonResponse({ ok: true, conversions: rows.results || [] });
  } catch (error) {
    console.error("Offerwall history error:", error);
    return jsonResponse({
      ok: false,
      error: error.message || "Unable to load Offerwall history."
    }, 400);
  }
}

async function handleOfferwallPostback(request, env) {
  try {
    const url = new URL(request.url);
    const userId = String(url.searchParams.get("user") || "");
    const transactionId = String(url.searchParams.get("tx") || "");
    const rawAmount = url.searchParams.get("amount");
    const status = String(url.searchParams.get("status") || "").toLowerCase();
    const test = String(url.searchParams.get("test") || "0");
    const receivedSignature = String(
      url.searchParams.get("sig") || url.searchParams.get("signature") || ""
    ).toLowerCase();
    const secret = String(env.OFFERWALL_SECRET || "");

    if (!secret) {
      console.error("Offerwall postback received without OFFERWALL_SECRET.");
      return new Response("NOT CONFIGURED", { status: 503 });
    }

    if (
      !userId || userId.length > 32 ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(transactionId) ||
      typeof rawAmount !== "string" || rawAmount.length > 32 ||
      !/^[a-f0-9]{64}$/.test(receivedSignature) ||
      !["credited", "reversed"].includes(status) ||
      !["0", "1"].includes(test)
    ) {
      return new Response("INVALID REQUEST", { status: 400 });
    }

    // Verify exactly the provider's documented signed fields, preserving
    // the original amount string (including a minus sign on reversals).
    const expectedSignature = bytesToHex(await hmacSha256(
      new TextEncoder().encode(secret),
      `${userId}:${transactionId}:${rawAmount}`
    ));

    if (!timingSafeEqual(expectedSignature, receivedSignature)) {
      console.warn("Offerwall postback rejected: invalid signature.");
      return new Response("FORBIDDEN", { status: 403 });
    }

    // Dashboard test callbacks are signature-checked but never stored/credited.
    // Their sample user/transaction identifiers need not be production IDs.
    if (test === "1") return new Response("OK", { status: 200 });

    if (!/^[1-9]\d{0,19}$/.test(userId) || transactionId.length < 8) {
      return new Response("INVALID PRODUCTION IDENTIFIER", { status: 400 });
    }

    const parsed = parseOfferwallPoints(rawAmount);
    if (!parsed) return new Response("INVALID AMOUNT", { status: 400 });
    if ((status === "credited" && parsed.sign !== 1) ||
        (status === "reversed" && parsed.sign !== -1)) {
      return new Response("STATUS AMOUNT MISMATCH", { status: 400 });
    }

    const db = getDatabase(env);
    const existing = await db.prepare(`
      SELECT telegram_id, points_scaled, provider_status, settlement_status
      FROM offerwall_conversions
      WHERE transaction_id = ?
    `).bind(transactionId).first();

    if (existing) {
      if (existing.telegram_id !== userId ||
          Number(existing.points_scaled) !== parsed.pointsScaled) {
        console.error("Offerwall transaction identity/amount mismatch:", transactionId);
        return new Response("TRANSACTION MISMATCH", { status: 409 });
      }

      if (status === "credited") {
        // Duplicate credit or a late original credit after a reversal:
        // never restore a reversed transaction.
        return new Response("OK", { status: 200 });
      }

      if (existing.provider_status === "REVERSED") {
        return new Response("OK", { status: 200 });
      }

      const nextSettlementStatus = existing.settlement_status === "PENDING_FUNDS"
        ? "REVERSED"
        : "REVERSAL_AFTER_SETTLEMENT";

      await db.prepare(`
        UPDATE offerwall_conversions
        SET provider_status = 'REVERSED',
            settlement_status = ?,
            last_callback_amount = ?,
            updated_at = ?,
            reversed_at = ?
        WHERE transaction_id = ?
          AND provider_status = 'CREDITED'
      `).bind(
        nextSettlementStatus,
        rawAmount,
        unixTime(),
        unixTime(),
        transactionId
      ).run();

      return new Response("OK", { status: 200 });
    }

    const now = unixTime();
    const isCredit = status === "credited";
    const rewardUnits = isCredit
      ? Math.round(parsed.pointsScaled * 100000000 / (10000 * OFFERWALL_POINTS_PER_USDT))
      : 0;
    // pointsScaled stores Points at 4 decimal places. Convert Points to USD micros:
    // (Points / 700) USD * 1,000,000, with Points = pointsScaled / 10,000.
    const revenueUsdMicros = isCredit
      ? Math.round(parsed.pointsScaled * 100 / OFFERWALL_POINTS_PER_USD)
      : 0;

    if (!Number.isSafeInteger(rewardUnits) || !Number.isSafeInteger(revenueUsdMicros)) {
      return new Response("AMOUNT OUT OF RANGE", { status: 400 });
    }

    // A reversal arriving before its original credit is recorded as reversed.
    // A later credit callback for this transaction will not resurrect it.
    await db.prepare(`
      INSERT OR IGNORE INTO offerwall_conversions (
        transaction_id,
        telegram_id,
        points_scaled,
        reward_units,
        revenue_usd_micros,
        provider_status,
        settlement_status,
        currency_amount,
        last_callback_amount,
        created_at,
        updated_at,
        reversed_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(
      transactionId,
      userId,
      parsed.pointsScaled,
      rewardUnits,
      revenueUsdMicros,
      isCredit ? "CREDITED" : "REVERSED",
      isCredit ? "PENDING_FUNDS" : "REVERSED",
      String(Math.abs(Number(rawAmount))),
      rawAmount,
      now,
      now,
      isCredit ? null : now
    ).run();

    const saved = await db.prepare(`
      SELECT telegram_id, points_scaled, provider_status, settlement_status
      FROM offerwall_conversions
      WHERE transaction_id = ?
    `).bind(transactionId).first();

    if (!saved || saved.telegram_id !== userId ||
        Number(saved.points_scaled) !== parsed.pointsScaled) {
      return new Response("TRANSACTION CONFLICT", { status: 409 });
    }

    // Close the narrow race where a reversal and its original credit arrive
    // concurrently and the reversal's initial lookup saw no row.
    if (status === "reversed" && saved.provider_status === "CREDITED") {
      await db.prepare(`
        UPDATE offerwall_conversions
        SET provider_status = 'REVERSED',
            settlement_status = CASE
              WHEN settlement_status = 'PENDING_FUNDS' THEN 'REVERSED'
              ELSE 'REVERSAL_AFTER_SETTLEMENT'
            END,
            last_callback_amount = ?,
            updated_at = ?,
            reversed_at = ?
        WHERE transaction_id = ?
          AND provider_status = 'CREDITED'
      `).bind(rawAmount, unixTime(), unixTime(), transactionId).run();
    }

    return new Response("OK", { status: 200 });
  } catch (error) {
    console.error("Offerwall postback processing error:", error);
    return new Response("TEMPORARY ERROR", { status: 500 });
  }
}

// ============================================================
// TASQO WALL, VERIFIED POSTBACKS AND SETTLEMENT TRACKING
// ============================================================

const TASQO_PLACEMENT_ID = "MKSWXS";
const TASQO_POINTS_PER_USD = 1000000;
const TASQO_USDT_UNITS_PER_USD = 100000000;
const TASQO_SIGNED_FIELDS = [
  "transaction_id", "event", "user_id", "task_id", "order_id",
  "offer_name", "payout", "amount", "currency", "ts", "ref_transaction_id",
  "ip", "country", "reversible_until", "reason"
];

function tasqoRfc3986(value) {
  return encodeURIComponent(String(value ?? "")).replace(/[!'()*]/g, ch =>
    "%" + ch.charCodeAt(0).toString(16).toUpperCase()
  );
}

function tasqoCanonical(params) {
  // Tasqo signs only fields actually present in the request. Optional fields
  // that are absent must be omitted; fields explicitly sent as empty stay in.
  return TASQO_SIGNED_FIELDS
    .filter(name => Object.prototype.hasOwnProperty.call(params, name))
    .sort()
    .map(name => `${tasqoRfc3986(name)}=${tasqoRfc3986(params[name])}`)
    .join("&");
}

function tasqoReversibleUntil(raw) {
  if (typeof raw !== "string" || raw === "") return null;
  const millis = Date.parse(raw);
  if (!Number.isFinite(millis)) return null;
  return Math.floor(millis / 1000);
}

function tasqoSafeAmount(raw) {
  if (typeof raw !== "string" || !/^(0|[1-9]\d{0,11})$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

function tasqoPayoutMicros(raw) {
  if (typeof raw !== "string" || !/^(0|[1-9]\d{0,8})(?:\.\d{1,6})?$/.test(raw)) return null;
  const [whole, fraction = ""] = raw.split(".");
  const value = Number(whole) * 1000000 + Number(fraction.padEnd(6, "0"));
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

async function handleTasqoLink(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);
    const registeredUser = await getRegisteredUser(db, user.id);
    if (!registeredUser || !validFaucetPayEmail(registeredUser.faucetpay_email)) {
      return jsonResponse({ ok: false, error: "Register your FaucetPay email before opening Tasqo Tasks." }, 403);
    }
    const secret = String(env.TASQO_SECRET || "");
    if (!secret) {
      console.error("Tasqo configuration is incomplete.");
      return jsonResponse({ ok: false, error: "Tasqo is being configured. Please try again later." }, 503);
    }
    const ts = String(unixTime());
    const sig = bytesToHex(await hmacSha256(
      new TextEncoder().encode(secret), `${user.id}:${ts}`
    ));
    const wallUrl = `https://wall.tasqo.pro/w/${TASQO_PLACEMENT_ID}?uid=${encodeURIComponent(user.id)}&ts=${ts}&sig=${sig}&lang=en`;
    return jsonResponse({ ok: true, wall_url: wallUrl });
  } catch (error) {
    console.error("Tasqo link error:", error);
    return jsonResponse({ ok: false, error: error.message || "Unable to open Tasqo right now." }, 400);
  }
}

async function handleTasqoHistory(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);
    const rows = await db.prepare(`
      SELECT transaction_id, task_id, order_id, offer_name, amount_points,
             reward_units, payout_usd_micros, provider_status, settlement_status,
             reversible_until, created_at, updated_at
      FROM tasqo_conversions WHERE telegram_id = ?
      ORDER BY created_at DESC LIMIT 30
    `).bind(user.id).all();
    return jsonResponse({ ok: true, conversions: rows.results || [] });
  } catch (error) {
    console.error("Tasqo history error:", error);
    return jsonResponse({ ok: false, error: error.message || "Unable to load Tasqo history." }, 400);
  }
}

async function handleTasqoPostback(request, env) {
  try {
    const url = new URL(request.url);
    const params = {};
    // GET is the configured Tasqo method. Preserve absent vs explicitly-empty
    // optional values because that distinction is part of Tasqo's signature.
    for (const key of TASQO_SIGNED_FIELDS) {
      const values = url.searchParams.getAll(key);
      if (values.length > 1) return new Response("DUPLICATE PARAMETER", { status: 400 });
      if (values.length === 1) params[key] = values[0];
    }
    const signatureValues = url.searchParams.getAll("sig");
    const secret = String(env.TASQO_SECRET || "");
    if (!secret) return new Response("NOT CONFIGURED", { status: 503 });

    const required = [
      "transaction_id", "event", "user_id", "task_id", "order_id",
      "offer_name", "payout", "amount", "currency", "ts"
    ];
    if (required.some(name => !Object.prototype.hasOwnProperty.call(params, name)) ||
        signatureValues.length !== 1 || !/^[a-f0-9]{64}$/.test(signatureValues[0]) ||
        !/^[A-Za-z0-9_-]{8,128}$/.test(params.transaction_id) ||
        !["approved", "reversed", "revision_requested", "rejected", "stage_available", "test"].includes(params.event) ||
        (params.event === "test" ? params.user_id !== "test-user" : !/^[1-9]\d{0,19}$/.test(params.user_id)) ||
        !/^(0|[1-9]\d{0,11})$/.test(params.amount) ||
        !/^(0|[1-9]\d{0,8})(?:\.\d{1,6})?$/.test(params.payout) ||
        !/^\d{10}$/.test(params.ts)) {
      return new Response("INVALID REQUEST", { status: 400 });
    }
    const expected = bytesToHex(await hmacSha256(
      new TextEncoder().encode(secret), tasqoCanonical(params)
    ));
    if (!timingSafeEqual(expected, signatureValues[0])) return new Response("FORBIDDEN", { status: 403 });

    const now = unixTime();
    const eventTime = Number(params.ts);
    if (!Number.isSafeInteger(eventTime) || Math.abs(now - eventTime) > 86400) {
      return new Response("STALE CALLBACK", { status: 400 });
    }
    // Tasqo's cabinet test is signed and must be acknowledged, but never
    // creates a callback, conversion, or user reward.
    if (params.event === "test") return new Response("OK", { status: 200 });
    if (["revision_requested", "rejected", "stage_available"].includes(params.event)) {
      return new Response("OK", { status: 200 });
    }

    const amountPoints = tasqoSafeAmount(params.amount);
    const payoutUsdMicros = tasqoPayoutMicros(params.payout);
    if (amountPoints === null || payoutUsdMicros === null) return new Response("INVALID AMOUNT", { status: 400 });
    if (params.event === "approved" && amountPoints <= 0) return new Response("INVALID AMOUNT", { status: 400 });
    const db = getDatabase(env);
    const tx = params.transaction_id;
    if (params.event === "approved") {
      const reversedFirst = await db.prepare(
        "SELECT 1 AS found FROM tasqo_reversal_refs WHERE ref_transaction_id = ? LIMIT 1"
      ).bind(tx).first();
      const rewardUnits = Math.round(amountPoints * TASQO_USDT_UNITS_PER_USD / TASQO_POINTS_PER_USD);
      if (!Number.isSafeInteger(rewardUnits) || rewardUnits <= 0) return new Response("AMOUNT OUT OF RANGE", { status: 400 });
      await db.prepare(`
        INSERT OR IGNORE INTO tasqo_callbacks
          (transaction_id,event,ref_transaction_id,user_id,task_id,order_id,offer_name,payout_usd_micros,amount_points,currency,ts,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(tx, params.event, params.ref_transaction_id || "", params.user_id, params.task_id,
        params.order_id, params.offer_name, payoutUsdMicros, amountPoints, params.currency,
        eventTime, now).run();
      await db.prepare(`
        INSERT OR IGNORE INTO tasqo_conversions
          (transaction_id,telegram_id,task_id,order_id,offer_name,amount_points,reward_units,payout_usd_micros,
           currency,provider_status,settlement_status,reversible_until,created_at,updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(tx, params.user_id, params.task_id, params.order_id, params.offer_name,
        amountPoints, rewardUnits, payoutUsdMicros, params.currency,
        reversedFirst ? "REVERSED" : "APPROVED", reversedFirst ? "REVERSED" : "PENDING_FUNDS",
        tasqoReversibleUntil(params.reversible_until), now, now).run();
      const saved = await db.prepare("SELECT telegram_id, amount_points, task_id FROM tasqo_conversions WHERE transaction_id = ?").bind(tx).first();
      if (!saved || saved.telegram_id !== params.user_id || Number(saved.amount_points) !== amountPoints || saved.task_id !== params.task_id) {
        return new Response("TRANSACTION CONFLICT", { status: 409 });
      }
      // Re-check after insert to cover a reversal racing with this approval.
      const lateReversal = await db.prepare(
        "SELECT 1 AS found FROM tasqo_reversal_refs WHERE ref_transaction_id = ? LIMIT 1"
      ).bind(tx).first();
      if (lateReversal) {
        await db.prepare(`
          UPDATE tasqo_conversions SET provider_status = 'REVERSED',
            settlement_status = CASE WHEN settlement_status = 'PENDING_FUNDS' THEN 'REVERSED' ELSE 'REVERSAL_AFTER_SETTLEMENT' END,
            updated_at = ?, reversed_at = ?
          WHERE transaction_id = ? AND provider_status = 'APPROVED'
        `).bind(unixTime(), unixTime(), tx).run();
      }
      return new Response("OK", { status: 200 });
    }

    // A reversal is a distinct callback transaction and references the credit.
    const ref = params.ref_transaction_id || "";
    if (!/^[A-Za-z0-9_-]{8,128}$/.test(ref)) return new Response("MISSING REVERSAL REFERENCE", { status: 400 });
    await db.prepare(`
      INSERT OR IGNORE INTO tasqo_callbacks
        (transaction_id,event,ref_transaction_id,user_id,task_id,order_id,offer_name,payout_usd_micros,amount_points,currency,ts,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    `).bind(tx, params.event, ref, params.user_id, params.task_id, params.order_id,
      params.offer_name, payoutUsdMicros, amountPoints, params.currency, eventTime, now).run();
    const callbackSaved = await db.prepare(
      "SELECT event, ref_transaction_id, user_id, amount_points FROM tasqo_callbacks WHERE transaction_id = ?"
    ).bind(tx).first();
    if (!callbackSaved || callbackSaved.event !== "reversed" || callbackSaved.ref_transaction_id !== ref ||
        callbackSaved.user_id !== params.user_id || Number(callbackSaved.amount_points) !== amountPoints) {
      return new Response("TRANSACTION CONFLICT", { status: 409 });
    }
    await db.prepare(`INSERT OR IGNORE INTO tasqo_reversal_refs (ref_transaction_id,reversal_transaction_id,created_at) VALUES (?,?,?)`)
      .bind(ref, tx, now).run();
    await db.prepare(`
      UPDATE tasqo_conversions
      SET provider_status = 'REVERSED',
          settlement_status = CASE WHEN settlement_status = 'PENDING_FUNDS' THEN 'REVERSED' ELSE 'REVERSAL_AFTER_SETTLEMENT' END,
          updated_at = ?, reversed_at = ?
      WHERE transaction_id = ? AND telegram_id = ? AND provider_status = 'APPROVED'
    `).bind(now, now, ref, params.user_id).run();
    return new Response("OK", { status: 200 });
  } catch (error) {
    console.error("Tasqo postback processing error:", error);
    return new Response("TEMPORARY ERROR", { status: 500 });
  }
}

async function handleAdminTasqoSettlement(request, env) {
  const body = await readJson(request);
  if (!body || typeof body.initData !== "string") return jsonResponse({ ok: false, error: "Administrator Telegram session is required." }, 401);
  let admin;
  try { admin = await verifyTelegramInitData(body.initData, env.TELEGRAM_BOT_TOKEN); }
  catch { return jsonResponse({ ok: false, error: "Administrator Telegram authentication failed or expired." }, 401); }
  const allowed = String(env.DEVICE_ADMIN_IDS || "").split(",").map(x => x.trim()).filter(Boolean);
  if (!allowed.includes(admin.id)) throw new DeviceAdminError();
  const db = getDatabase(env);
  await requireExistingAdminDeviceBinding(db, admin.id, body.installation_id);
  const transactionId = String(body.transaction_id || "");
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(transactionId) || body.confirm_funds_received !== true) {
    return jsonResponse({ ok: false, error: "A valid Tasqo transaction ID and explicit funds-received confirmation are required." }, 400);
  }
  const result = await db.prepare(`
    UPDATE tasqo_conversions SET settlement_status = 'FUNDS_RECEIVED', updated_at = ?, funds_received_at = ?
    WHERE transaction_id = ? AND provider_status = 'APPROVED' AND settlement_status = 'PENDING_FUNDS'
  `).bind(unixTime(), unixTime(), transactionId).run();
  if (!result.meta?.changes) return jsonResponse({ ok: false, error: "Transaction not found, already processed, or reversed." }, 409);
  return jsonResponse({ ok: true, transaction_id: transactionId, settlement_status: "FUNDS_RECEIVED", note: "Funds receipt recorded. Reward is eligible for payout processing; no automatic FaucetPay payment was initiated." });
}

// ADMIN: READ-ONLY DASHBOARD
// ============================================================

// TELEGRAM ADVERTISING MARKETPLACE — PHASE 1 CONFIGURATION
// Public advertiser price: $0.002 per completion.
// User reward: $0.001 per completion. Internal allocation remains private.
// All amounts are integer USDT units (100,000,000 = 1 USDT).
// ============================================================
const MARKETPLACE_USER_REWARD_UNITS = 100000;
const MARKETPLACE_TOTAL_COST_UNITS = 200000;
const MARKETPLACE_COMMISSION_BPS = 5000;
// BOT/MINI_APP duration surcharge: 0.01 USDT per second above the 30-second minimum, once per campaign.
const MARKETPLACE_DURATION_SURCHARGE_PER_SECOND_UNITS = 1000000;

async function marketplaceAuthenticate(request, env) {
  // Verify Telegram initData, ensure the users foreign-key parent exists, and enforce production installation binding.
  const body = await readJson(request);
  if (!body || typeof body.initData !== "string") {
    throw new Error("Telegram initData is required.");
  }
  const user = await verifyTelegramInitData(body.initData, env.TELEGRAM_BOT_TOKEN);
  const db = getDatabase(env);
  const now = unixTime();
  await db.prepare(`
    INSERT OR IGNORE INTO users (telegram_id, faucetpay_email, created_at, updated_at)
    VALUES (?, NULL, ?, ?)
  `).bind(user.id, now, now).run();
  await verifyDeviceBinding(db, user.id, body.installation_id);
  return { body, user, db };
}

async function marketplaceEnsureAdvertiser(db, telegramId, businessName = "") {
  const now = unixTime();
  await db.batch([
    db.prepare(`INSERT OR IGNORE INTO marketplace_advertisers
      (telegram_id,status,business_name,created_at,updated_at)
      VALUES (?,'ACTIVE',?,?,?)`).bind(telegramId, businessName || null, now, now),
    db.prepare(`INSERT OR IGNORE INTO marketplace_wallets
      (advertiser_telegram_id,available_units,reserved_units,updated_at)
      VALUES (?,0,0,?)`).bind(telegramId, now)
  ]);
  return db.prepare(`SELECT telegram_id,status,business_name,created_at,updated_at
    FROM marketplace_advertisers WHERE telegram_id=?`).bind(telegramId).first();
}

function marketplaceSafeText(value, max, field) {
  const v = String(value ?? "").trim();
  if (!v || v.length > max) throw new Error(`${field} must contain 1–${max} characters.`);
  return v;
}

function marketplaceTelegramUrl(value) {
  const raw = String(value || "").trim();
  let u;
  try { u = new URL(raw); } catch { throw new Error("Enter a valid Telegram link beginning with https://t.me/."); }
  if (u.protocol !== "https:" || !["t.me", "www.t.me", "telegram.me", "www.telegram.me"].includes(u.hostname.toLowerCase()) || !u.pathname || u.pathname === "/") {
    throw new Error("Campaign links must be valid https://t.me/ Telegram links.");
  }
  return u.toString();
}

async function handleMarketplaceAdvertiser(request, env) {
  try {
    const { body, user, db } = await marketplaceAuthenticate(request, env);
    const name = body.business_name == null ? "" : marketplaceSafeText(body.business_name, 100, "Business name");
    const advertiser = await marketplaceEnsureAdvertiser(db, user.id, name);
    if (advertiser.status !== "ACTIVE") return jsonResponse({ ok:false, error:"Your advertiser account is suspended. Contact Rapid Ads support." }, 403);
    const wallet = await db.prepare(`SELECT available_units,reserved_units FROM marketplace_wallets WHERE advertiser_telegram_id=?`).bind(user.id).first();
    return jsonResponse({ ok:true, advertiser, wallet: wallet || {available_units:0,reserved_units:0}, currency:"USDT", deposit_status:"NOT_CONNECTED" });
  } catch (error) {
    return jsonResponse({ ok:false, error:error.message || "Unable to load advertiser account." }, 400);
  }
}

async function handleMarketplaceDashboard(request, env) {
  try {
    const { user, db } = await marketplaceAuthenticate(request, env);
    const advertiser = await db.prepare(`SELECT telegram_id,status,business_name,created_at FROM marketplace_advertisers WHERE telegram_id=?`).bind(user.id).first();
    if (!advertiser) return jsonResponse({ ok:true, registered:false, wallet:{available_units:0,reserved_units:0}, campaigns:[] });
    if (advertiser.status !== "ACTIVE") return jsonResponse({ ok:false,error:"Your advertiser account is suspended." },403);
    const [wallet,campaigns] = await Promise.all([
      db.prepare(`SELECT available_units,reserved_units FROM marketplace_wallets WHERE advertiser_telegram_id=?`).bind(user.id).first(),
      db.prepare(`SELECT id,campaign_type,title,description,telegram_url,duration_seconds,reward_units,max_completions,budget_units,disclosure_accepted,status,review_note,created_at,updated_at FROM marketplace_campaigns WHERE advertiser_telegram_id=? ORDER BY created_at DESC LIMIT 100`).bind(user.id).all()
    ]);
    const deposits = await db.prepare(`SELECT id,amount_units,status,created_at,updated_at,confirmed_at FROM marketplace_deposits WHERE advertiser_telegram_id=? ORDER BY created_at DESC LIMIT 20`).bind(user.id).all();
    return jsonResponse({ ok:true,registered:true,advertiser,wallet:wallet||{available_units:0,reserved_units:0},campaigns:campaigns.results||[],deposits:deposits.results||[],pricing:{advertiser_cost_units:MARKETPLACE_TOTAL_COST_UNITS,user_reward_units:MARKETPLACE_USER_REWARD_UNITS,completions_per_usd:500},deposits_enabled:env.FAUCETPAY_MERCHANT_ENABLED === "true" });
  } catch (error) { return jsonResponse({ok:false,error:error.message||"Unable to load marketplace dashboard."},400); }
}

function marketplaceAmountToUnits(value) {
  const raw = String(value ?? "").trim();
  if (!/^\d+(?:\.\d{1,8})?$/.test(raw)) throw new Error("Enter an amount with up to 8 decimal places.");
  const [whole, fraction = ""] = raw.split(".");
  const units = Number(whole) * 100000000 + Number((fraction + "00000000").slice(0, 8));
  if (!Number.isSafeInteger(units) || units < 100000000) throw new Error("Minimum deposit is 1 USDT.");
  return units;
}
function marketplacePaymentAmountToUnits(value) {
  // Provider-reported amounts must be parsed independently of the 1 USDT
  // minimum imposed on new deposit requests. This allows safe detection of
  // legitimate partial payments below the minimum without crediting them.
  const raw = String(value ?? "").trim();
  if (!/^\d+(?:\.\d{1,8})?$/.test(raw)) throw new Error("Invalid verified payment amount.");
  const [whole, fraction = ""] = raw.split(".");
  const units = Number(whole) * 100000000 + Number((fraction + "00000000").slice(0, 8));
  if (!Number.isSafeInteger(units) || units <= 0) throw new Error("Invalid verified payment amount.");
  return units;
}
function marketplaceUnitsToAmount(units) {
  const n = Number(units);
  return `${Math.floor(n / 100000000)}.${String(n % 100000000).padStart(8,"0")}`;
}
async function handleMarketplaceDepositCreate(request, env) {
  try {
    if (env.FAUCETPAY_MERCHANT_ENABLED !== "true") return jsonResponse({ok:false,error:"Marketplace deposits are currently disabled."},403);
    const {body,user,db} = await marketplaceAuthenticate(request,env);
    if (body.deposit_warning_accepted !== true) {
      return jsonResponse({ok:false,error:"You must accept the deposit payment warning before proceeding."},400);
    }
    const advertiser = await db.prepare(`SELECT status FROM marketplace_advertisers WHERE telegram_id=?`).bind(user.id).first();
    if (!advertiser || advertiser.status !== "ACTIVE") return jsonResponse({ok:false,error:"Open an active advertiser account before depositing."},403);
    const units = marketplaceAmountToUnits(body.amount);
    // Validate all redirect configuration before creating a pending financial record.
    const configuredFrontend = String(env.MARKETPLACE_FRONTEND_URL || "").trim();
    let frontendUrl;
    try { frontendUrl = new URL(configuredFrontend); } catch { throw new Error("MARKETPLACE_FRONTEND_URL must be configured before deposits can be enabled."); }
    if (frontendUrl.protocol !== "https:" || frontendUrl.username || frontendUrl.password) throw new Error("MARKETPLACE_FRONTEND_URL must be a valid HTTPS URL.");
    const base = frontendUrl.toString().replace(/\/$/, "");
    const callbackUrl = new URL("/faucetpay-merchant-callback", request.url).toString();
    const id = randomId("md");
    const now = unixTime();
    // Record explicit, versioned warning acceptance together with the deposit.
    // D1 batch is transactional: neither row is committed on partial failure.
    await db.batch([
      db.prepare(`INSERT INTO marketplace_deposits (id,advertiser_telegram_id,provider,amount_units,status,idempotency_key,created_at,updated_at) VALUES (?,?,'FAUCETPAY',?,'PENDING',?,?,?)`).bind(id,user.id,units,`faucetpay-deposit:${id}`,now,now),
      db.prepare(`INSERT INTO marketplace_deposit_consents (deposit_id,advertiser_telegram_id,policy_version,accepted,accepted_at) VALUES (?,?,?,1,?)`).bind(id,user.id,"2026-12-31-v1",now)
    ]);
    return jsonResponse({ok:true,deposit_id:id,checkout:{action:"https://faucetpay.io/merchant/webscr",method:"POST",fields:{merchant_username:"godonspack",item_description:"Rapid Ads Marketplace wallet deposit",amount1:marketplaceUnitsToAmount(units),currency1:"USDT",currency2:"USDT",custom:id,callback_url:callbackUrl,success_url:base+"?marketplace_deposit=success",cancel_url:base+"?marketplace_deposit=cancel"}}});
  } catch(error) { return jsonResponse({ok:false,error:error.message||"Unable to create deposit."},400); }
}
async function handleFaucetPayMerchantCallback(request,env) {
  const fail = (message,status=400) => new Response(message,{status,headers:{"Content-Type":"text/plain; charset=utf-8"}});
  try {
    if (request.headers.get("content-type")?.toLowerCase().includes("application/x-www-form-urlencoded") !== true) return fail("Expected form callback",415);
    const raw = await request.text();
    if (raw.length > 12000) return fail("Callback too large",413);
    const form = new URLSearchParams(raw);
    const token = String(form.get("token")||"");
    const depositId = String(form.get("custom")||"");
    if (!/^[a-zA-Z0-9_-]{10,160}$/.test(token) || !/^md_[0-9a-f-]{36}$/i.test(depositId)) return fail("Invalid callback identifiers");
    const db = getDatabase(env);
    let deposit = await db.prepare(`SELECT * FROM marketplace_deposits WHERE id=? AND provider='FAUCETPAY'`).bind(depositId).first();
    if (!deposit) return fail("Unknown deposit",404);

    // In production schema CONFIRMED is the final successfully credited state:
    // the status change, wallet increment and ledger insert commit in one D1 batch.
    if (deposit.status === "CONFIRMED") {
      const prior = deposit.provider_reference
        ? await db.prepare(`SELECT id FROM marketplace_ledger WHERE owner_type='ADVERTISER' AND owner_id=? AND reference_type='DEPOSIT' AND reference_id=? AND idempotency_key=?`).bind(deposit.advertiser_telegram_id,depositId,`faucetpay-deposit:${deposit.provider_reference}`).first()
        : null;
      return prior ? new Response("OK",{status:200}) : fail("Confirmed deposit is awaiting reconciliation",503);
    }
    if (deposit.status === "FAILED" || deposit.status === "CANCELLED") return new Response("Deposit not creditable",{status:200});
    if (deposit.status !== "PENDING") return fail("Deposit is not awaiting payment",409);

    const verifyResponse = await fetch(`https://faucetpay.io/merchant/get-payment/${encodeURIComponent(token)}`,{method:"GET",headers:{"Accept":"application/json"}});
    if (!verifyResponse.ok) return fail("FaucetPay verification unavailable",502);
    const verified = await verifyResponse.json();
    if (verified.valid !== true || String(verified.merchant_username||"").toLowerCase() !== "godonspack" || String(verified.custom||"") !== depositId || String(verified.currency1||"").toUpperCase() !== "USDT" || String(verified.currency2||"").toUpperCase() !== "USDT" || !String(verified.transaction_id||"")) return fail("Payment verification did not match this deposit",400);
    const paidUnits = marketplacePaymentAmountToUnits(verified.amount1);
    const now = unixTime();
    const transactionId = String(verified.transaction_id);

    // The production schema intentionally has only PENDING/CONFIRMED/FAILED/CANCELLED.
    // Underpayments are retained as FAILED with provider evidence and never credited.
    if (paidUnits < Number(deposit.amount_units)) {
      await db.prepare(`UPDATE marketplace_deposits SET status='FAILED',provider_reference=?,provider_payload_json=?,updated_at=? WHERE id=? AND status='PENDING'`).bind(transactionId,JSON.stringify({ ...verified, marketplace_note:"Verified underpayment; no wallet credit issued." }),now,depositId).run();
      return new Response("Verified payment was below the requested deposit; no credit issued",{status:200});
    }

    await db.prepare(`INSERT OR IGNORE INTO marketplace_wallets (advertiser_telegram_id,available_units,reserved_units,updated_at) VALUES (?,0,0,?)`).bind(deposit.advertiser_telegram_id,now).run();
    const creditUnits = paidUnits; // Credit the verified amount actually settled, including overpayments.
    const results = await db.batch([
      db.prepare(`UPDATE marketplace_deposits SET status='CONFIRMED',provider_reference=?,provider_payload_json=?,confirmed_at=?,updated_at=? WHERE id=? AND status='PENDING' AND provider_reference IS NULL`).bind(transactionId,JSON.stringify(verified),now,now,depositId),
      db.prepare(`UPDATE marketplace_wallets SET available_units=available_units+?,updated_at=? WHERE advertiser_telegram_id=? AND changes()=1`).bind(creditUnits,now,deposit.advertiser_telegram_id),
      db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?,'ADVERTISER',?,'AVAILABLE',?,'DEPOSIT',?,?,?,? WHERE changes()=1`).bind(randomId("ml"),deposit.advertiser_telegram_id,creditUnits,depositId,`faucetpay-deposit:${transactionId}`,`FaucetPay deposit ${transactionId}`,now),
      // If any prior conditional write failed, deliberately violate the ledger CHECK constraint.
      // D1 batch transactions then roll back the deposit, wallet and ledger writes together.
      db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?, 'ATOMICITY_GUARD_FAIL', '', 'AVAILABLE', 1, 'GUARD', ?, ?, 'Rollback guard', ? WHERE changes()<>1`).bind(randomId("mlguard"),depositId,`atomic-guard:${depositId}:${transactionId}`,now)
    ]);
    const changed = Number(results?.[0]?.meta?.changes||0);
    const walletChanged = Number(results?.[1]?.meta?.changes||0);
    const ledgerChanged = Number(results?.[2]?.meta?.changes||0);
    if (changed !== 1 || walletChanged !== 1 || ledgerChanged !== 1) throw new Error("Atomic FaucetPay wallet credit did not affect exactly one row per operation.");
    return new Response("OK",{status:200});
  } catch(error) {
    console.error("FaucetPay Merchant callback failed:",error?.message||"unknown error");
    return fail("Callback processing failed",503);
  }
}

async function handleMarketplaceCampaignCreate(request, env) {
  try {
    const { body,user,db } = await marketplaceAuthenticate(request,env);
    const advertiser = await db.prepare(`SELECT status FROM marketplace_advertisers WHERE telegram_id=?`).bind(user.id).first();
    if (!advertiser || advertiser.status !== "ACTIVE") return jsonResponse({ok:false,error:"Register an active advertiser account before creating a campaign."},403);
    const type = String(body.campaign_type||"").toUpperCase();
    if (!["BOT","MINI_APP","CHANNEL","GROUP"].includes(type)) throw new Error("Choose BOT, MINI_APP, CHANNEL or GROUP.");
    const title = marketplaceSafeText(body.title,100,"Campaign title");
    const description = marketplaceSafeText(body.description,2000,"Campaign description");
    const telegramUrl = marketplaceTelegramUrl(body.telegram_url);
    const maxCompletions = Number(body.max_completions);
    if (!Number.isSafeInteger(maxCompletions) || maxCompletions < 100 || maxCompletions > 100000) throw new Error("A campaign must include at least 100 completions (maximum 100,000).");
    const duration = type === "BOT" || type === "MINI_APP" ? Number(body.duration_seconds) : null;
    const disclosureAccepted = type === "BOT" || type === "MINI_APP" ? body.disclosure_accepted === true : false;
    if (duration !== null && (!Number.isInteger(duration) || duration < 30 || duration > 300)) throw new Error("Bot and Mini App task duration must be between 30 seconds and 5 minutes.");
    if (duration !== null && !disclosureAccepted) throw new Error("You must accept the time-based verification limitation before creating this campaign.");
    const durationSurchargeUnits = duration === null ? 0 : (duration - 30) * MARKETPLACE_DURATION_SURCHARGE_PER_SECOND_UNITS;
    const budgetUnits = maxCompletions * MARKETPLACE_TOTAL_COST_UNITS + durationSurchargeUnits;
    if (!Number.isSafeInteger(budgetUnits)) throw new Error("Campaign budget is too large.");
    const now = unixTime();
    const id = randomId("mc");
    await db.prepare(`INSERT INTO marketplace_campaigns
      (id,advertiser_telegram_id,campaign_type,title,description,telegram_url,duration_seconds,reward_units,max_completions,budget_units,commission_bps,disclosure_accepted,status,created_at,updated_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'DRAFT',?,?)`).bind(
        id,user.id,type,title,description,telegramUrl,duration,MARKETPLACE_USER_REWARD_UNITS,maxCompletions,budgetUnits,MARKETPLACE_COMMISSION_BPS,disclosureAccepted?1:0,now,now
      ).run();
    if (type === "CHANNEL" || type === "GROUP") {
      const m = telegramUrl.match(/^https:\/\/(?:www\.)?(?:t\.me|telegram\.me)\/([^/?#]+)/i);
      await db.prepare(`INSERT INTO marketplace_membership_targets (campaign_id,target_username,bot_status) VALUES (?,?,'NOT_CHECKED')`).bind(id,m?m[1]:null).run();
    }
    return jsonResponse({ok:true,campaign_id:id,status:"DRAFT",pricing:{max_completions:maxCompletions,user_reward_per_completion_units:MARKETPLACE_USER_REWARD_UNITS,advertiser_cost_per_completion_units:MARKETPLACE_TOTAL_COST_UNITS,duration_surcharge_units:durationSurchargeUnits,total_required_budget_units:budgetUnits},message:"Campaign draft created. It cannot be submitted for review until the advertiser wallet is funded."},201);
  } catch(error) { return jsonResponse({ok:false,error:error.message||"Unable to create campaign."},400); }
}

async function handleMarketplaceCampaignUpdate(request, env) {
  try {
    const { body, user, db } = await marketplaceAuthenticate(request, env);
    const campaignId = String(body.campaign_id || "");
    if (!/^mc_[0-9a-f-]{36}$/i.test(campaignId)) return jsonResponse({ok:false,error:"Invalid campaign ID."},400);
    const campaign = await db.prepare(`SELECT id,campaign_type,status FROM marketplace_campaigns WHERE id=? AND advertiser_telegram_id=?`).bind(campaignId,user.id).first();
    if (!campaign || campaign.status !== "DRAFT") return jsonResponse({ok:false,error:"Only your own campaigns that are still in DRAFT status can be edited."},409);
    const advertiser = await db.prepare(`SELECT status FROM marketplace_advertisers WHERE telegram_id=?`).bind(user.id).first();
    if (!advertiser || advertiser.status !== "ACTIVE") return jsonResponse({ok:false,error:"An active advertiser account is required to edit a draft."},403);
    const type = String(body.campaign_type || "").toUpperCase();
    if (! ["BOT","MINI_APP","CHANNEL","GROUP"].includes(type)) throw new Error("Choose BOT, MINI_APP, CHANNEL or GROUP.");
    const title = marketplaceSafeText(body.title,100,"Campaign title");
    const description = marketplaceSafeText(body.description,2000,"Campaign description");
    const telegramUrl = marketplaceTelegramUrl(body.telegram_url);
    const maxCompletions = Number(body.max_completions);
    if (!Number.isSafeInteger(maxCompletions) || maxCompletions < 100 || maxCompletions > 100000) throw new Error("A campaign must include at least 100 completions (maximum 100,000).");
    const timed = type === "BOT" || type === "MINI_APP";
    const duration = timed ? Number(body.duration_seconds) : null;
    const disclosureAccepted = timed && body.disclosure_accepted === true;
    if (timed && (!Number.isInteger(duration) || duration < 30 || duration > 300)) throw new Error("Bot and Mini App task duration must be between 30 seconds and 5 minutes.");
    if (timed && !disclosureAccepted) throw new Error("You must accept the time-based verification limitation before saving this draft.");
    const durationSurchargeUnits = duration === null ? 0 : (duration - 30) * MARKETPLACE_DURATION_SURCHARGE_PER_SECOND_UNITS;
    const budgetUnits = maxCompletions * MARKETPLACE_TOTAL_COST_UNITS + durationSurchargeUnits;
    if (!Number.isSafeInteger(budgetUnits)) throw new Error("Campaign budget is too large.");
    const now = unixTime();
    const update = await db.prepare(`UPDATE marketplace_campaigns SET campaign_type=?,title=?,description=?,telegram_url=?,duration_seconds=?,max_completions=?,budget_units=?,disclosure_accepted=?,updated_at=? WHERE id=? AND advertiser_telegram_id=? AND status='DRAFT'`).bind(type,title,description,telegramUrl,duration,maxCompletions,budgetUnits,disclosureAccepted?1:0,now,campaignId,user.id).run();
    if (!update.meta || update.meta.changes !== 1) return jsonResponse({ok:false,error:"Draft could not be updated. Refresh and try again."},409);
    if (type === "CHANNEL" || type === "GROUP") {
      const match = telegramUrl.match(/^https:\/\/(?:www\.)?(?:t\.me|telegram\.me)\/([^/?#]+)/i);
      await db.prepare(`INSERT INTO marketplace_membership_targets (campaign_id,target_username,bot_status) VALUES (?,?, 'NOT_CHECKED') ON CONFLICT(campaign_id) DO UPDATE SET target_username=excluded.target_username,telegram_chat_id=NULL,bot_status='NOT_CHECKED',bot_can_restrict_members=NULL,last_error=NULL,verified_at=NULL,last_checked_at=NULL`).bind(campaignId,match?match[1]:null).run();
    } else {
      await db.prepare(`DELETE FROM marketplace_membership_targets WHERE campaign_id=?`).bind(campaignId).run();
    }
    return jsonResponse({ok:true,campaign_id:campaignId,status:"DRAFT",budget_units:budgetUnits,duration_surcharge_units:durationSurchargeUnits,message:"Campaign draft updated. It remains unpublished."});
  } catch (error) { return jsonResponse({ok:false,error:error.message||"Unable to update campaign draft."},400); }
}

async function handleMarketplaceCampaignSubmit(request, env) {
  try {
    const {body,user,db}=await marketplaceAuthenticate(request,env);
    const campaignId=String(body.campaign_id||"");
    if (!/^mc_[0-9a-f-]{36}$/i.test(campaignId)) return jsonResponse({ok:false,error:"Invalid campaign ID."},400);
    const campaign=await db.prepare(`SELECT * FROM marketplace_campaigns WHERE id=? AND advertiser_telegram_id=?`).bind(campaignId,user.id).first();
    if(!campaign || campaign.status!=="DRAFT") return jsonResponse({ok:false,error:"Draft campaign not found or already submitted."},404);
    const wallet=await db.prepare(`SELECT available_units FROM marketplace_wallets WHERE advertiser_telegram_id=?`).bind(user.id).first();
    if(!wallet || Number(wallet.available_units)<Number(campaign.budget_units)) return jsonResponse({ok:false,error:"Insufficient available funds. Fund your advertiser wallet before submitting this campaign.",required_units:campaign.budget_units,available_units:wallet?.available_units||0,deposit_enabled:false},409);
    const now=unixTime();
    const results=await db.batch([
      db.prepare(`UPDATE marketplace_wallets SET available_units=available_units-?,reserved_units=reserved_units+?,updated_at=? WHERE advertiser_telegram_id=? AND available_units>=?`).bind(campaign.budget_units,campaign.budget_units,now,user.id,campaign.budget_units),
      db.prepare(`INSERT INTO marketplace_campaign_budget (campaign_id,advertiser_telegram_id,reserved_units,spent_units,released_units,updated_at) SELECT ?,?,?,0,0,? WHERE changes()=1`).bind(campaignId,user.id,campaign.budget_units,now),
      db.prepare(`UPDATE marketplace_campaigns SET status='PENDING_REVIEW',updated_at=? WHERE id=? AND status='DRAFT' AND changes()=1`).bind(now,campaignId),
      db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?,'ADVERTISER',?,'AVAILABLE',?,?,? ,?,'Campaign budget reserved',? WHERE changes()=1`).bind(randomId("ml"),user.id,-campaign.budget_units,"CAMPAIGN",campaignId,`campaign-reserve:${campaignId}`,now),
      db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?,'ADVERTISER',?,'RESERVED',?,?,? ,?,'Campaign budget reserved',? WHERE changes()=1`).bind(randomId("ml"),user.id,campaign.budget_units,"CAMPAIGN",campaignId,`campaign-reserve-credit:${campaignId}`,now),
      // Force a CHECK failure (and D1 batch rollback) if any conditional reservation write did not occur.
      db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?, 'ATOMICITY_GUARD_FAIL', '', 'AVAILABLE', 1, 'GUARD', ?, ?, 'Rollback guard', ? WHERE changes()<>1`).bind(randomId("mlguard"),campaignId,`campaign-reserve-guard:${campaignId}`,now)
    ]);
    if(Number(results[0]?.meta?.changes||0)!==1) return jsonResponse({ok:false,error:"Wallet balance changed. Refresh your dashboard and try again."},409);
    return jsonResponse({ok:true,campaign_id:campaignId,status:"PENDING_REVIEW",reserved_units:campaign.budget_units,message:"Campaign submitted for administrator review."});
  } catch(error) { return jsonResponse({ok:false,error:error.message||"Unable to submit campaign."},400); }
}

async function marketplaceAuthenticateAdmin(request,env) {
  const body=await readJson(request);
  if(!body || typeof body.initData!=="string") throw new Error("Administrator Telegram session is required.");
  const admin=await verifyTelegramInitData(body.initData,env.TELEGRAM_BOT_TOKEN);
  const allowed=String(env.DEVICE_ADMIN_IDS||"").split(",").map(x=>x.trim()).filter(Boolean);
  if(!allowed.includes(admin.id)) throw new DeviceAdminError();
  const db=getDatabase(env);
  const now=unixTime();
  await db.prepare(`
    INSERT OR IGNORE INTO users (telegram_id, faucetpay_email, created_at, updated_at)
    VALUES (?, NULL, ?, ?)
  `).bind(admin.id, now, now).run();
  await requireExistingAdminDeviceBinding(db,admin.id,body.installation_id);
  return {body,admin,db};
}

async function handleAdminMarketplaceCampaigns(request,env) {
  try {
    const {db,body}=await marketplaceAuthenticateAdmin(request,env);
    const status=String(body.status||"PENDING_REVIEW").toUpperCase();
    if(!["DRAFT","PENDING_REVIEW","ACTIVE","PAUSED","REJECTED","COMPLETED","CANCELLED","ALL"].includes(status)) return jsonResponse({ok:false,error:"Invalid campaign status filter."},400);
    const rows=status==="ALL"
      ? await db.prepare(`SELECT id,advertiser_telegram_id,campaign_type,title,description,telegram_url,duration_seconds,reward_units,max_completions,budget_units,status,review_note,created_at,updated_at FROM marketplace_campaigns ORDER BY created_at DESC LIMIT 200`).all()
      : await db.prepare(`SELECT id,advertiser_telegram_id,campaign_type,title,description,telegram_url,duration_seconds,reward_units,max_completions,budget_units,status,review_note,created_at,updated_at FROM marketplace_campaigns WHERE status=? ORDER BY created_at DESC LIMIT 200`).bind(status).all();
    return jsonResponse({ok:true,campaigns:rows.results||[]});
  } catch(error) { return jsonResponse({ok:false,error:error.message||"Unable to load campaigns."},error instanceof DeviceAdminError?403:401); }
}

async function handleAdminMarketplaceCampaignReview(request,env) {
  try {
    const {body,admin,db}=await marketplaceAuthenticateAdmin(request,env);
    const id=String(body.campaign_id||"");
    const action=String(body.action||"").toUpperCase();
    const note=body.note==null?null:String(body.note).trim().slice(0,500);
    if(!/^mc_[0-9a-f-]{36}$/i.test(id) || !["APPROVE","REJECT"].includes(action)) return jsonResponse({ok:false,error:"Valid campaign ID and APPROVE or REJECT action are required."},400);
    const campaign=await db.prepare(`SELECT id,status FROM marketplace_campaigns WHERE id=?`).bind(id).first();
    if(!campaign || campaign.status!=="PENDING_REVIEW") return jsonResponse({ok:false,error:"Pending campaign not found."},404);
    const next=action==="APPROVE"?"ACTIVE":"REJECTED";
    const now=unixTime();
    const statements=[
      db.prepare(`UPDATE marketplace_campaigns SET status=?,review_note=?,reviewed_by=?,reviewed_at=?,updated_at=? WHERE id=? AND status='PENDING_REVIEW'`).bind(next,note,admin.id,now,now,id)
    ];
    if(action==="REJECT") {
      // A campaign awaiting review has not spent any task rewards. Release its
      // entire reservation exactly once, and only if the state transition wins.
      statements.push(
        db.prepare(`UPDATE marketplace_campaign_budget SET released_units=reserved_units,updated_at=? WHERE campaign_id=? AND spent_units=0 AND released_units=0 AND changes()=1 AND EXISTS (SELECT 1 FROM marketplace_campaigns WHERE id=? AND status='REJECTED' AND reviewed_by=? AND reviewed_at=?) AND EXISTS (SELECT 1 FROM marketplace_wallets w WHERE w.advertiser_telegram_id=marketplace_campaign_budget.advertiser_telegram_id AND w.reserved_units>=marketplace_campaign_budget.reserved_units)`).bind(now,id,id,admin.id,now),
        db.prepare(`UPDATE marketplace_wallets SET available_units=available_units+(SELECT reserved_units FROM marketplace_campaign_budget WHERE campaign_id=?),reserved_units=reserved_units-(SELECT reserved_units FROM marketplace_campaign_budget WHERE campaign_id=?),updated_at=? WHERE advertiser_telegram_id=(SELECT advertiser_telegram_id FROM marketplace_campaign_budget WHERE campaign_id=?) AND changes()=1 AND EXISTS (SELECT 1 FROM marketplace_campaign_budget WHERE campaign_id=? AND released_units=reserved_units AND updated_at=?) AND reserved_units >= (SELECT reserved_units FROM marketplace_campaign_budget WHERE campaign_id=?)`).bind(id,id,now,id,id,now,id),
        db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?,'ADVERTISER',advertiser_telegram_id,'RESERVED',-reserved_units,'CAMPAIGN',campaign_id,?,'Rejected campaign reservation released',? FROM marketplace_campaign_budget WHERE campaign_id=? AND released_units=reserved_units AND updated_at=? AND changes()=1`).bind(randomId("ml"),`campaign-reject-reserved:${id}`,now,id,now),
        db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?,'ADVERTISER',advertiser_telegram_id,'AVAILABLE',reserved_units,'CAMPAIGN',campaign_id,?,'Rejected campaign funds returned',? FROM marketplace_campaign_budget WHERE campaign_id=? AND released_units=reserved_units AND updated_at=? AND changes()=1`).bind(randomId("ml"),`campaign-reject-available:${id}`,now,id,now),
        db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?, 'ATOMICITY_GUARD_FAIL', '', 'AVAILABLE', 1, 'GUARD', ?, ?, 'Rollback guard', ? WHERE changes()<>1`).bind(randomId("mlguard"),id,`campaign-reject-guard:${id}`,now)
      );
    } else {
      // Do not write an approval audit record if the state transition lost a race.
      statements.push(db.prepare(`INSERT INTO marketplace_ledger (id,owner_type,owner_id,account,amount_units,reference_type,reference_id,idempotency_key,description,created_at) SELECT ?, 'ATOMICITY_GUARD_FAIL', '', 'AVAILABLE', 1, 'GUARD', ?, ?, 'Rollback guard', ? WHERE changes()<>1`).bind(randomId("mlguard"),id,`campaign-approve-guard:${id}`,now));
    }
    statements.push(db.prepare(`INSERT INTO marketplace_admin_audit (id,admin_telegram_id,action,target_type,target_id,reason,metadata_json,created_at) VALUES (?,?,?,'CAMPAIGN',?,?,?,?)`).bind(randomId("maa"),admin.id,action,id,note,JSON.stringify({status:next,refund_reserved_funds:action==="REJECT"}),now));
    const results=await db.batch(statements);
    if(Number(results[0]?.meta?.changes||0)!==1) return jsonResponse({ok:false,error:"Campaign review state changed. Refresh and try again."},409);
    if(action==="REJECT" && (Number(results[1]?.meta?.changes||0)!==1 || Number(results[2]?.meta?.changes||0)!==1 || Number(results[3]?.meta?.changes||0)!==1 || Number(results[4]?.meta?.changes||0)!==1)) return jsonResponse({ok:false,error:"Campaign was rejected but its reservation release did not complete fully. Please reconcile this campaign before further wallet activity."},500);
    return jsonResponse({ok:true,campaign_id:id,status:next,funds_released:action==="REJECT"});
  } catch(error) { return jsonResponse({ok:false,error:error.message||"Unable to review campaign."},error instanceof DeviceAdminError?403:401); }
}

async function handleAdminMarketplaceSettings(request,env) {
  try {
    const {body,admin,db}=await marketplaceAuthenticateAdmin(request,env);
    if(body.commission_bps!==5000) return jsonResponse({ok:false,error:"The current marketplace pricing is fixed at 50% commission (5,000 basis points). A different rate requires a deliberate pricing migration."},400);
    const now=unixTime();
    await db.prepare(`INSERT INTO marketplace_settings (setting_key,setting_value,updated_at) VALUES ('commission_bps','5000',?) ON CONFLICT(setting_key) DO UPDATE SET setting_value='5000',updated_at=excluded.updated_at`).bind(now).run();
    await db.prepare(`INSERT INTO marketplace_admin_audit (id,admin_telegram_id,action,target_type,target_id,reason,metadata_json,created_at) VALUES (?,?, 'SET_COMMISSION','SETTING','commission_bps',NULL,?,?)`).bind(randomId("maa"),admin.id,JSON.stringify({commission_bps:5000}),now).run();
    return jsonResponse({ok:true,commission_bps:5000,platform_share_percent:50,user_reward_share_percent:50});
  } catch(error) { return jsonResponse({ok:false,error:error.message||"Unable to update marketplace settings."},error instanceof DeviceAdminError?403:401); }
}


async function handleAdminDashboard(request, env) {
  const body = await readJson(request);

  if (!body || typeof body.initData !== "string") {
    return jsonResponse({
      ok: false,
      error: "Administrator Telegram session is required."
    }, 401);
  }

  let admin;

  try {
    admin = await verifyTelegramInitData(
      body.initData,
      env.TELEGRAM_BOT_TOKEN
    );
  } catch {
    return jsonResponse({
      ok: false,
      error: "Administrator Telegram authentication failed or expired."
    }, 401);
  }

  const allowedAdmins = String(env.DEVICE_ADMIN_IDS || "")
    .split(",")
    .map(id => id.trim())
    .filter(Boolean);

  if (!allowedAdmins.includes(admin.id)) {
    throw new DeviceAdminError();
  }

  const db = getDatabase(env);

  await requireExistingAdminDeviceBinding(
    db,
    admin.id,
    body.installation_id
  );

  try {
    const now = unixTime();
    const today = new Date().toISOString().slice(0, 10);
    const month = today.slice(0, 7);
    const sevenDaysAgo = now - (7 * 86400);
    const monthStart = Math.floor(
      Date.parse(`${month}-01T00:00:00Z`) / 1000
    );

    const [
      users,
      registrations,
      security,
      monetagSessions,
      paymentStatuses,
      monetagPayouts,
      tbcPayouts,
      referralPayouts,
      revenueSummary,
      revenueMonthly,
      payoutMonthly,
      payoutDaily,
      referralStats
    ] = await Promise.all([

      // User totals and registration coverage.
      db.prepare(`
        SELECT
          COUNT(*) AS total_users,
          SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END)
            AS registrations_today,
          SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END)
            AS registrations_last_7_days,
          SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END)
            AS registrations_this_month
        FROM users
      `).bind(
        Math.floor(Date.parse(`${today}T00:00:00Z`) / 1000),
        sevenDaysAgo,
        monthStart
      ).first(),

      // Daily registration trend.
      db.prepare(`
        SELECT
          date(created_at, 'unixepoch') AS day,
          COUNT(*) AS registrations
        FROM users
        WHERE created_at >= ?
        GROUP BY day
        ORDER BY day
      `).bind(sevenDaysAgo).all(),

      // Security and device monitoring.
      db.prepare(`
        SELECT
          (SELECT COUNT(*) FROM device_bindings)
            AS active_device_bindings,
          (SELECT COUNT(*) FROM device_binding_audit)
            AS device_binding_audit_events,
          (SELECT COUNT(*) FROM ip_registrations)
            AS recorded_ip_registrations,
          (SELECT COUNT(DISTINCT ip_hash) FROM ip_registrations)
            AS distinct_ip_hashes,
          (SELECT COUNT(*) FROM ip_registration_locks
            WHERE expires_at > ?) AS active_ip_locks
      `).bind(now).first(),

      // Monetag session status totals.
      db.prepare(`
        SELECT
          status,
          COUNT(*) AS session_count,
          SUM(reward_units) AS reward_units
        FROM monetag_sessions
        GROUP BY status
        ORDER BY status
      `).all(),

      // All payment records, grouped by status.
      db.prepare(`
        SELECT
          status,
          currency,
          COUNT(*) AS payment_count,
          SUM(amount_units) AS amount_units
        FROM payments
        GROUP BY status, currency
        ORDER BY status, currency
      `).all(),

      // Monetag payouts only.
      db.prepare(`
        SELECT
          p.status,
          p.currency,
          COUNT(*) AS payment_count,
          SUM(p.amount_units) AS amount_units
        FROM payments p
        INNER JOIN monetag_sessions m
          ON m.id = p.session_id
        GROUP BY p.status, p.currency
        ORDER BY p.status, p.currency
      `).all(),

      // TBCAds Daily Bonus payouts.
      // These are already included in payments.
      db.prepare(`
        SELECT
          status,
          currency,
          COUNT(*) AS claim_count,
          SUM(amount_units) AS amount_units
        FROM tbc_daily_claims
        GROUP BY status, currency
        ORDER BY status, currency
      `).all(),

      // Referral payouts are separate from payments.
      db.prepare(`
        SELECT
          status,
          currency,
          COUNT(*) AS reward_count,
          SUM(amount_units) AS amount_units
        FROM referral_rewards
        GROUP BY status, currency
        ORDER BY status, currency
      `).all(),

      // Monetag advertising revenue from imported CSV data.
      db.prepare(`
        SELECT
          currency,
          COUNT(*) AS reporting_days,
          SUM(impressions) AS impressions,
          SUM(profit) AS revenue,
          MIN(report_date) AS first_report_date,
          MAX(report_date) AS last_report_date,
          MAX(imported_at) AS last_imported_at
        FROM monetag_revenue_daily
        GROUP BY currency
      `).all(),

      // Monthly Monetag revenue.
      db.prepare(`
        SELECT
          substr(report_date, 1, 7) AS month,
          currency,
          SUM(impressions) AS impressions,
          SUM(profit) AS revenue
        FROM monetag_revenue_daily
        GROUP BY month, currency
        ORDER BY month
      `).all(),

      // Monthly paid payments plus separate referral rewards.
      // TBC claims are not added again.
      db.prepare(`
        SELECT
          month,
          currency,
          SUM(payment_count) AS payment_count,
          SUM(amount_units) AS amount_units
        FROM (
          SELECT
            strftime('%Y-%m', created_at, 'unixepoch') AS month,
            currency,
            COUNT(*) AS payment_count,
            SUM(amount_units) AS amount_units
          FROM payments
          WHERE status = 'PAID'
          GROUP BY month, currency

          UNION ALL

          SELECT
            strftime('%Y-%m', created_at, 'unixepoch') AS month,
            currency,
            COUNT(*) AS payment_count,
            SUM(amount_units) AS amount_units
          FROM referral_rewards
          WHERE status = 'PAID'
          GROUP BY month, currency
        )
        GROUP BY month, currency
        ORDER BY month
      `).all(),

      // Daily paid payouts, with TBC and Monetag categories.
      db.prepare(`
        SELECT
          date(p.created_at, 'unixepoch') AS day,
          p.currency,
          CASE
            WHEN EXISTS (
              SELECT 1
              FROM tbc_daily_claims t
              WHERE t.payment_id = p.id
            ) THEN 'TBCADS'
            ELSE 'MONETAG'
          END AS category,
          COUNT(*) AS payment_count,
          SUM(p.amount_units) AS amount_units
        FROM payments p
        WHERE p.status = 'PAID'
        GROUP BY day, p.currency, category

        UNION ALL

        SELECT
          date(created_at, 'unixepoch') AS day,
          currency,
          'REFERRAL' AS category,
          COUNT(*) AS payment_count,
          SUM(amount_units) AS amount_units
        FROM referral_rewards
        WHERE status = 'PAID'
        GROUP BY day, currency
        ORDER BY day
      `).all(),

      // Referral activity.
      db.prepare(`
        SELECT
          (SELECT COUNT(*) FROM referrals)
            AS total_referrals,
          (SELECT COUNT(*) FROM referrals
            WHERE status = 'QUALIFIED')
            AS qualified_referrals,
          (SELECT COUNT(*) FROM referral_ad_completions)
            AS verified_ad_completions,
          (SELECT COUNT(*) FROM referral_rewards)
            AS total_referral_rewards
      `).first()
    ]);

    const offerwallSummary = await db.prepare(`
      SELECT
        provider_status,
        settlement_status,
        COUNT(*) AS conversion_count,
        SUM(reward_units) AS reward_units,
        SUM(revenue_usd_micros) AS revenue_usd_micros
      FROM offerwall_conversions
      GROUP BY provider_status, settlement_status
      ORDER BY provider_status, settlement_status
    `).all();

    const offerwallRecent = await db.prepare(`
      SELECT
        transaction_id,
        telegram_id,
        points_scaled,
        reward_units,
        revenue_usd_micros,
        provider_status,
        settlement_status,
        created_at,
        updated_at
      FROM offerwall_conversions
      ORDER BY created_at DESC
      LIMIT 25
    `).all();

    const tasqoSummary = await db.prepare(`
      SELECT provider_status, settlement_status, COUNT(*) AS conversion_count,
             SUM(amount_points) AS amount_points, SUM(reward_units) AS reward_units,
             SUM(payout_usd_micros) AS payout_usd_micros
      FROM tasqo_conversions GROUP BY provider_status, settlement_status
      ORDER BY provider_status, settlement_status
    `).all();

    const tasqoRecent = await db.prepare(`
      SELECT transaction_id, telegram_id, task_id, order_id, offer_name, amount_points,
             reward_units, payout_usd_micros, currency, provider_status, settlement_status,
             reversible_until, created_at, updated_at, funds_received_at, reversed_at
      FROM tasqo_conversions ORDER BY created_at DESC LIMIT 30
    `).all();

    const paidPaymentTotals = await db.prepare(`
      SELECT
        currency,
        COUNT(*) AS payment_count,
        SUM(amount_units) AS amount_units
      FROM payments
      WHERE status = 'PAID'
      GROUP BY currency
    `).all();

    const paidReferralTotals = await db.prepare(`
      SELECT
        currency,
        COUNT(*) AS reward_count,
        SUM(amount_units) AS amount_units
      FROM referral_rewards
      WHERE status = 'PAID'
      GROUP BY currency
    `).all();

    const combinedPaidTotals = new Map();

for (const row of paidPaymentTotals.results || []) {
  const currency = row.currency || "UNKNOWN";

  combinedPaidTotals.set(currency, {
    currency,
    transaction_count: Number(row.payment_count || 0),
    amount_units: Number(row.amount_units || 0)
  });
}

for (const row of paidReferralTotals.results || []) {
  const currency = row.currency || "UNKNOWN";

  const existing = combinedPaidTotals.get(currency) || {
    currency,
    transaction_count: 0,
    amount_units: 0
  };

  existing.transaction_count += Number(row.reward_count || 0);
  existing.amount_units += Number(row.amount_units || 0);

  combinedPaidTotals.set(currency, existing);
}

    return jsonResponse({
      ok: true,
      dashboard: {
        generated_at: now,
        timezone: "UTC",

        users: users || {},
        registration_trend: registrations.results || [],

        security: security || {},

        monetag: {
          sessions: monetagSessions.results || [],
          payouts: monetagPayouts.results || [],
          revenue: revenueSummary.results || [],
          monthly_revenue: revenueMonthly.results || []
        },

        payments: {
          all_statuses: paymentStatuses.results || [],
          paid_totals: paidPaymentTotals.results || []
        },

        tbcads: {
          payouts: tbcPayouts.results || [],
          note: "TBCAds payouts are included in payments totals."
        },

        referrals: {
          statistics: referralStats || {},
          payouts: referralPayouts.results || [],
          paid_totals: paidReferralTotals.results || []
        },

        offerwall: {
          conversions: offerwallSummary.results || [],
          recent: offerwallRecent.results || [],
          note: "Offerwall conversions remain pending until provider funds are received. Offerwall revenue is kept separate from Monetag revenue and estimated profit."
        },

        tasqo: {
          conversions: tasqoSummary.results || [],
          recent: tasqoRecent.results || [],
          points_per_usd: TASQO_POINTS_PER_USD,
          note: "Tasqo rewards remain pending until an administrator confirms receipt of the corresponding provider funds. Funds-received status does not initiate an automatic FaucetPay payment."
        },

        finance: {
          monthly_payouts: payoutMonthly.results || [],
          combined_paid_totals: Array.from(combinedPaidTotals.values()),
          daily_payouts: payoutDaily.results || [],
          operating_expenses: {
            tracked: false,
            amount: null
          },
          net_profit: {
            available: false,
            reason: "Operating expenses have not yet been recorded."
          }
        }
      }
    });

  } catch (error) {
    console.error("Admin dashboard error:", error);

    return jsonResponse({
      ok: false,
      error: "Unable to load administrator dashboard data."
    }, 500);
  }
}

function validFaucetPayEmail(email) {
  if (typeof email !== "string" || email.length > 254) {
    return false;
  }

  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());
}

// ============================================================
// IP REGISTRATION PROTECTION
// ============================================================

async function getIpHash(request, env) {
  if (!env.IP_HASH_SECRET) {
    throw new Error("IP_HASH_SECRET is not configured.");
  }

  // Only trust Cloudflare's connection IP header.
  // Never use a client-supplied IP address.
  const ip = String(
    request.headers.get("CF-Connecting-IP") || ""
  ).trim().toLowerCase();

  if (!ip || ip.length > 100) {
    throw new Error("Unable to identify your connection IP.");
  }

  const hash = await hmacSha256(
    new TextEncoder().encode(env.IP_HASH_SECRET),
    ip
  );

  return bytesToHex(hash);
}

function isConstraintError(error) {
  return String(error?.message || "")
    .toLowerCase()
    .includes("constraint");
}

async function countRecentIpRegistrations(db, ipHash) {
  const cutoff = unixTime() - 86400;

  const result = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM ip_registrations
    WHERE ip_hash = ?
      AND created_at >= ?
  `).bind(ipHash, cutoff).first();

  return Number(result?.total || 0);
}

async function acquireIpRegistrationLock(db, ipHash, telegramId) {
  const now = unixTime();
  const expiresAt = now + 300; // 5 minutes

  const result = await db.prepare(`
    INSERT INTO ip_registration_locks (
      ip_hash,
      telegram_id,
      expires_at,
      created_at
    )
    VALUES (?, ?, ?, ?)

    ON CONFLICT(ip_hash) DO UPDATE SET
      telegram_id = excluded.telegram_id,
      expires_at = excluded.expires_at,
      created_at = excluded.created_at

    WHERE
      ip_registration_locks.expires_at <= excluded.created_at
      OR ip_registration_locks.telegram_id = excluded.telegram_id
  `).bind(
    ipHash,
    telegramId,
    expiresAt,
    now
  ).run();

  return Number(result.meta?.changes || 0) === 1;
}

  async function releaseIpRegistrationLock(db, ipHash, telegramId) {
  await db.prepare(`
    DELETE FROM ip_registration_locks
    WHERE ip_hash = ?
      AND telegram_id = ?
  `).bind(
    ipHash,
    telegramId
  ).run();
  }

async function registerFaucetPayEmail(
  db,
  request,
  env,
  user,
  email,
  turnstileToken
) {
  if (!validFaucetPayEmail(email)) {
    throw new Error("Enter a valid FaucetPay email address.");
  }

  const normalizedEmail = email.trim().toLowerCase();
  const now = unixTime();

  function isFaucetPayEmailConflict(error) {
    const message = String(error?.message || error).toLowerCase();

    return message.includes(
      "this faucetpay email is already registered"
    );
  }

  function throwRegistrationError(error) {
    if (isFaucetPayEmailConflict(error)) {
      throw new Error(
        "This FaucetPay email is already registered to another Telegram account."
      );
    }

    throw error;
  }

  const existingUser = await getRegisteredUser(db, user.id);

  // Existing accounts can update their email without an IP lock.
  if (existingUser) {
    try {
      await db.prepare(`
        UPDATE users
        SET faucetpay_email = ?,
            updated_at = ?
        WHERE telegram_id = ?
      `).bind(
        normalizedEmail,
        now,
        user.id
      ).run();

    } catch (error) {
      throwRegistrationError(error);
    }

    return {
      registered: true,
      faucetpay_email: normalizedEmail,
      existing_account: true
    };
  }

  const ipHash = await getIpHash(request, env);

  // Acquire the IP lock BEFORE counting registrations.
  const lockAcquired = await acquireIpRegistrationLock(
    db,
    ipHash,
    user.id
  );

  if (!lockAcquired) {
    const error = new Error(
      "Another registration from this network is in progress. Please try again shortly."
    );
    error.code = "IP_REGISTRATION_BUSY";
    throw error;
  }

  try {
    const recentRegistrations =
      await countRecentIpRegistrations(db, ipHash);

    // The third and subsequent accounts require Turnstile.
    if (recentRegistrations >= 2) {
      if (!turnstileToken) {
        const error = new Error(
          "Security verification required."
        );
        error.code = "TURNSTILE_REQUIRED";
        throw error;
      }

      await verifyTurnstileToken(turnstileToken, env);
    }

    // Create the user and IP registration transactionally.
    const results = await db.batch([
      db.prepare(`
        INSERT INTO users (
          telegram_id,
          faucetpay_email,
          created_at,
          updated_at
        )
        VALUES (?, ?, ?, ?)
      `).bind(
        user.id,
        normalizedEmail,
        now,
        now
      ),

      db.prepare(`
        INSERT INTO ip_registrations (
          ip_hash,
          telegram_id,
          created_at
        )
        VALUES (?, ?, ?)
      `).bind(
        ipHash,
        user.id,
        now
      )
    ]);

    if (
      Number(results[0]?.meta?.changes || 0) !== 1 ||
      Number(results[1]?.meta?.changes || 0) !== 1
    ) {
      throw new Error("Registration could not be completed.");
    }

    await releaseIpRegistrationLock(db, ipHash, user.id);

    return {
      registered: true,
      faucetpay_email: normalizedEmail,
      existing_account: false
    };

  } catch (error) {
    // Keep the lock when waiting for the same account to complete
    // its Turnstile challenge. It expires automatically after 5 minutes.
    if (error.code !== "TURNSTILE_REQUIRED") {
      await releaseIpRegistrationLock(db, ipHash, user.id);
    }

    if (isFaucetPayEmailConflict(error)) {
      throw new Error(
        "This FaucetPay email is already registered to another Telegram account."
      );
    }

    if (!isConstraintError(error)) {
      throw error;
    }

    // A concurrent registration for this Telegram account
    // may have completed first.
    const currentUser = await getRegisteredUser(db, user.id);

    if (currentUser) {
      try {
        await db.prepare(`
          UPDATE users
          SET faucetpay_email = ?,
              updated_at = ?
          WHERE telegram_id = ?
        `).bind(
          normalizedEmail,
          now,
          user.id
        ).run();

      } catch (updateError) {
        throwRegistrationError(updateError);
      }

      return {
        registered: true,
        faucetpay_email: normalizedEmail,
        existing_account: true
      };
    }

    throw new Error("Registration failed. Please try again.");
  }
}

async function getRegisteredUser(db, telegramId) {
  return await db.prepare(`
    SELECT telegram_id, faucetpay_email, created_at
    FROM users
    WHERE telegram_id = ?
  `).bind(telegramId).first();
}


async function checkTelegramChannelMembership(env, telegramId) {
  if (!env.TELEGRAM_BOT_TOKEN) {
    throw new Error("Telegram bot authentication is not configured.");
  }

  let telegramResponse;
  try {
    telegramResponse = await fetch(
      `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/getChatMember`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          chat_id: CONFIG.TELEGRAM_CHANNEL_ID,
          user_id: Number(telegramId)
        })
      }
    );
  } catch (error) {
    console.error("Telegram membership request failed:", error);
    throw new Error("Could not contact Telegram to verify your membership. Please try again.");
  }

  let telegramResult;
  try {
    telegramResult = await telegramResponse.json();
  } catch {
    throw new Error("Telegram returned an unreadable membership response. Please try again.");
  }

  // Do not treat Telegram/API errors as a membership cancellation.
  // Fail closed for access, but preserve the saved membership record for retry.
  if (!telegramResponse.ok || telegramResult?.ok !== true) {
    console.error("Telegram membership verification failed:", telegramResult);
    throw new Error("Telegram could not verify your membership right now. Please try again shortly.");
  }

  const memberStatus = telegramResult.result?.status;
  return (
    memberStatus === "creator" ||
    memberStatus === "administrator" ||
    memberStatus === "member" ||
    (memberStatus === "restricted" && telegramResult.result?.is_member === true)
  );
}

async function requireChannelAccess(db, env, telegramId) {
  const isMember = await checkTelegramChannelMembership(env, telegramId);

  if (isMember) {
    await db.prepare(`
      INSERT INTO channel_memberships (telegram_id, verified_at)
      VALUES (?, ?)
      ON CONFLICT(telegram_id) DO UPDATE SET verified_at = excluded.verified_at
    `).bind(telegramId, unixTime()).run();
    return true;
  }

  // Revoke the saved verification immediately when Telegram confirms
  // that the user is no longer a member.
  await db.prepare(`
    DELETE FROM channel_memberships
    WHERE telegram_id = ?
  `).bind(telegramId).run();

  throw new Error(
    "Your Rapid Ads channel membership is no longer active. Please rejoin @rapidads_channel and verify your membership to continue."
  );
}

async function handleChannelMembership(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    const isMember = await checkTelegramChannelMembership(env, user.id);

    if (!isMember) {
      await db.prepare(`
        DELETE FROM channel_memberships
        WHERE telegram_id = ?
      `).bind(user.id).run();

      return jsonResponse({
        ok: true,
        member: false,
        verified: false,
        message: "You are no longer a member of the Rapid Ads channel. Please rejoin and verify again."
      });
    }

    await db.prepare(`
      INSERT INTO channel_memberships (telegram_id, verified_at)
      VALUES (?, ?)
      ON CONFLICT(telegram_id) DO UPDATE SET verified_at = excluded.verified_at
    `).bind(user.id, unixTime()).run();

    return jsonResponse({
      ok: true,
      member: true,
      verified: true
    });

  } catch (error) {
    console.error("Channel membership error:", error);
    return jsonResponse({
      ok: false,
      error: error.message || "Membership verification failed."
    }, 400);
  }
}

async function hasUnresolvedPayment(db, telegramId) {
  // Any uncertain FaucetPay attempt is automatically closed after 30 seconds.
  // The original payout is never retried; a new claim creates a new attempt.
  const now = unixTime();
  const cutoff = now - 30;

  await db.batch([
    db.prepare(`
      UPDATE payments
      SET status = 'FAILED', updated_at = ?
      WHERE telegram_id = ?
        AND status = 'UNKNOWN'
        AND updated_at <= ?
    `).bind(now, telegramId, cutoff),
    db.prepare(`
      UPDATE tbc_daily_claims
      SET status = 'FAILED', updated_at = ?
      WHERE telegram_id = ?
        AND status = 'UNKNOWN'
        AND updated_at <= ?
    `).bind(now, telegramId, cutoff)
  ]);

  return await db.prepare(`
    SELECT id
    FROM payments
    WHERE status IN ('PROCESSING', 'UNKNOWN')
      AND telegram_id = ?

    UNION ALL

    SELECT id
    FROM telemonix_promo_claims
    WHERE status IN ('PROCESSING', 'UNKNOWN')
      AND telegram_id = ?

    LIMIT 1
  `).bind(telegramId, telegramId).first();
}

// ============================================================
// FAUCETPAY EMAIL REGISTRATION
// ============================================================

async function handleFaucetPayEmail(request, env) {
  try {
    const { body, user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);

      const result = await registerFaucetPayEmail(
      db,
      request,
      env,
      user,
      body.faucetpay_email,
      body.turnstile_token
    );

    await finalizePendingReferralsForUser(
  db,
  user.id
);

    return jsonResponse({
      ok: true,
      ...result
    });

    } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message,
      code: error.code || null
    }, 400);
  }
}

// ============================================================
// MONETAG DAILY COUNTS
// ============================================================

async function getMonetagDailyCount(db, telegramId) {
  const daily = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM monetag_sessions
    WHERE telegram_id = ?
      AND date(created_at, 'unixepoch') = ?
      AND ymid NOT LIKE 'rapop_%'
  `).bind(
    telegramId,
    utcDateKey()
  ).first();

  return Number(daily?.total || 0);
}

async function getPopupDailyCount(db, telegramId) {
  const daily = await db.prepare(`
    SELECT COUNT(*) AS total
    FROM monetag_sessions
    WHERE telegram_id = ?
      AND ymid LIKE 'rapop_%'
      AND verified_at IS NOT NULL
      AND date(verified_at, 'unixepoch') = ?
  `).bind(
    telegramId,
    utcDateKey()
  ).first();

  return Number(daily?.total || 0);
}

// ============================================================
// MONETAG INTERSTITIAL COOLDOWN
// ============================================================

async function getMonetagCooldown(db, telegramId) {
  const latest = await db.prepare(`
    SELECT finished_at
    FROM monetag_cooldowns
    WHERE telegram_id = ?
  `).bind(telegramId).first();

  if (!latest) {
    return 0;
  }

  return Math.max(
    0,
    CONFIG.MONETAG_COOLDOWN_SECONDS -
      (unixTime() - Number(latest.finished_at))
  );
}

async function ensureMonetagCooldown(db, session) {
  const now = unixTime();

  await db.prepare(`
    INSERT INTO monetag_cooldowns (
      telegram_id,
      session_id,
      finished_at
    )
    VALUES (?, ?, ?)
    ON CONFLICT(telegram_id)
    DO UPDATE SET
      session_id = excluded.session_id,
      finished_at = excluded.finished_at
    WHERE (
      SELECT rowid
      FROM monetag_sessions
      WHERE id = excluded.session_id
    ) > (
      SELECT rowid
      FROM monetag_sessions
      WHERE id = monetag_cooldowns.session_id
    )
  `).bind(
    session.telegram_id,
    session.id,
    now
  ).run();
}

// ============================================================
// MONETAG POPUP COOLDOWN
// ============================================================

async function getMonetagPopupCooldown(db, telegramId) {
  const latest = await db.prepare(`
    SELECT finished_at
    FROM monetag_popup_cooldowns
    WHERE telegram_id = ?
  `).bind(telegramId).first();

  if (!latest) {
    return 0;
  }

  return Math.max(
    0,
    CONFIG.MONETAG_POPUP_COOLDOWN_SECONDS -
      (unixTime() - Number(latest.finished_at))
  );
}

// ============================================================
// MONETAG INTERSTITIAL COOLDOWN ACTIONS
// ============================================================

async function handleMonetagCooldown(request, env) {
  try {
    const { body, user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);

    const action = String(body.action || "check_cooldown");
    const now = unixTime();
    if (action === "finish_popup_watch") {
  const ymid = String(body.ymid || "");

  if (!ymid.startsWith(CONFIG.MONETAG_POPUP_PREFIX)) {
    throw new Error("Invalid Popup session ID.");
  }

  const session = await db.prepare(`
    SELECT id, status
    FROM monetag_sessions
    WHERE telegram_id = ?
      AND ymid = ?
  `).bind(user.id, ymid).first();

  if (!session) {
    throw new Error("Popup session not found.");
  }

  // Start cooldown only once for this session.
  await db.prepare(`
    INSERT INTO monetag_popup_cooldowns (
      telegram_id,
      session_id,
      finished_at
    )
    VALUES (?, ?, ?)
    ON CONFLICT(telegram_id)
    DO UPDATE SET
      session_id = excluded.session_id,
      finished_at = excluded.finished_at
    WHERE
      monetag_popup_cooldowns.session_id != excluded.session_id
      AND (
        SELECT rowid
        FROM monetag_sessions
        WHERE id = excluded.session_id
      ) > (
        SELECT rowid
        FROM monetag_sessions
        WHERE id = monetag_popup_cooldowns.session_id
      )
  `).bind(user.id, session.id, now).run();

  const cooldown = await db.prepare(`
    SELECT session_id, finished_at
    FROM monetag_popup_cooldowns
    WHERE telegram_id = ?
  `).bind(user.id).first();

  const remaining = cooldown?.session_id === session.id
    ? Math.max(
        0,
        CONFIG.MONETAG_POPUP_COOLDOWN_SECONDS -
          (now - Number(cooldown.finished_at))
      )
    : 0;

  return jsonResponse({
    ok: true,
    cooldown_started: cooldown?.session_id === session.id,
    remaining_seconds: remaining
  });
}

    if (action === "cancel_watch") {
      const token = String(body.reservation_token || "");

      if (!token) {
        throw new Error("Reservation token is required.");
      }

      const result = await db.prepare(`
        DELETE FROM monetag_reservations
        WHERE telegram_id = ?
          AND reservation_token = ?
          AND NOT EXISTS (
            SELECT 1
            FROM monetag_sessions
            WHERE monetag_sessions.telegram_id = ?
              AND monetag_sessions.reservation_token = ?
          )
      `).bind(user.id, token, user.id, token).run();

      return jsonResponse({
        ok: true,
        cancelled: Number(result.meta?.changes || 0) > 0
      });
    }

    if (action === "finish_watch") {
      const token = String(body.reservation_token || "");
      const ymid = String(body.ymid || "");

      if (!token || !ymid) {
        throw new Error("Reservation token and session ID are required.");
      }

      const session = await db.prepare(`
        SELECT id, status, reservation_token
        FROM monetag_sessions
        WHERE telegram_id = ?
          AND ymid = ?
          AND ymid NOT LIKE 'rapop_%'
      `).bind(user.id, ymid).first();

      if (!session) {
        throw new Error("Monetag session not found.");
      }

      if (session.reservation_token !== token) {
        throw new Error("Reservation token does not match this session.");
      }

      await db.prepare(`
        INSERT INTO monetag_cooldowns (
          telegram_id,
          session_id,
          finished_at
        )
        VALUES (?, ?, ?)
        ON CONFLICT(telegram_id)
        DO UPDATE SET
          session_id = excluded.session_id,
          finished_at = excluded.finished_at
        WHERE
          monetag_cooldowns.session_id = excluded.session_id
          OR (
            SELECT rowid
            FROM monetag_sessions
            WHERE id = excluded.session_id
          ) > (
            SELECT rowid
            FROM monetag_sessions
            WHERE id = monetag_cooldowns.session_id
          )
      `).bind(user.id, session.id, now).run();

      const cooldown = await db.prepare(`
        SELECT session_id, finished_at
        FROM monetag_cooldowns
        WHERE telegram_id = ?
      `).bind(user.id).first();

      if (!cooldown) {
        throw new Error("Unable to record Monetag cooldown.");
      }

      await db.prepare(`
        DELETE FROM monetag_reservations
        WHERE telegram_id = ?
          AND reservation_token = ?
      `).bind(user.id, token).run();

      const remaining = Math.max(
        0,
        CONFIG.MONETAG_COOLDOWN_SECONDS -
          (now - Number(cooldown.finished_at))
      );

      return jsonResponse({
        ok: true,
        cooldown_started: true,
        cooldown_seconds: CONFIG.MONETAG_COOLDOWN_SECONDS,
        remaining_seconds: remaining,
        attempt_recorded: true,
        reward_credited: false,
        reward_eligible_for_review:
          cooldown.session_id === session.id &&
          session.status === "VERIFIED"
      });
    }

    if (action !== "check_cooldown" && action !== "reserve_watch") {
      throw new Error("Unsupported Monetag action.");
    }

    const registeredUser = await getRegisteredUser(db, user.id);

    if (!registeredUser?.faucetpay_email) {
      return jsonResponse({
        ok: false,
        registered: false,
        can_watch: false,
        error: "Register your FaucetPay email before watching ads."
      }, 403);
    }

    if (await hasUnresolvedPayment(db, user.id)) {
      return jsonResponse({
        ok: false,
        can_watch: false,
        error: "You have an unresolved payment. Please wait for reconciliation before starting another ad session."
      }, 409);
    }

    const remaining = await getMonetagCooldown(db, user.id);
    const dailyCount = await getMonetagDailyCount(db, user.id);
    const dailyRemaining = Math.max(
      0,
      CONFIG.MONETAG_DAILY_LIMIT - dailyCount
    );

    if (action === "check_cooldown") {
      return jsonResponse({
        ok: true,
        can_watch: remaining === 0 && dailyRemaining > 0,
        remaining_seconds: remaining,
        daily_count: dailyCount,
        daily_remaining: dailyRemaining
      });
    }

    if (remaining > 0) {
      return jsonResponse({
        ok: true,
        can_watch: false,
        remaining_seconds: remaining
      });
    }

    if (dailyRemaining <= 0) {
      return jsonResponse({
        ok: false,
        can_watch: false,
        error: "Daily Monetag limit reached."
      }, 429);
    }

    const existingReservation = await db.prepare(`
      SELECT reservation_token, expires_at
      FROM monetag_reservations
      WHERE telegram_id = ?
    `).bind(user.id).first();

    if (
      existingReservation &&
      Number(existingReservation.expires_at) >= now
    ) {
      const existingSession = await db.prepare(`
        SELECT id
        FROM monetag_sessions
        WHERE telegram_id = ?
          AND reservation_token = ?
        LIMIT 1
      `).bind(user.id, existingReservation.reservation_token).first();

      if (!existingSession) {
        return jsonResponse({
          ok: true,
          can_watch: true,
          reservation_token: existingReservation.reservation_token,
          remaining_seconds: 0,
          reservation_reused: true
        });
      }

      return jsonResponse({
        ok: false,
        can_watch: false,
        error: "An advertisement session is already registered. Please wait for it to finish."
      }, 409);
    }

    await db.prepare(`
      DELETE FROM monetag_reservations
      WHERE telegram_id = ?
        AND expires_at < ?
    `).bind(user.id, now).run();

    const token = randomId("reservation");

    try {
      await db.prepare(`
        INSERT INTO monetag_reservations (
          telegram_id,
          reservation_token,
          expires_at,
          created_at
        )
        VALUES (?, ?, ?, ?)
      `).bind(
        user.id,
        token,
        now + CONFIG.MONETAG_RESERVATION_SECONDS,
        now
      ).run();

    } catch (error) {
      if (isConstraintError(error)) {
        return jsonResponse({
          ok: false,
          can_watch: false,
          error: "A watch reservation is already active."
        }, 409);
      }

      throw error;
    }

    return jsonResponse({
      ok: true,
      can_watch: true,
      reservation_token: token,
      remaining_seconds: 0
    });

  } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message
    }, 400);
  }
}

// ============================================================
// MONETAG REWARDED INTERSTITIAL REGISTRATION
// ============================================================

async function handleMonetagRegister(request, env) {
  try {
    const { body, user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);

    const ymid = String(body.ymid || "");
    const reservationToken = String(body.reservation_token || "");

    if (
      !/^[a-zA-Z0-9_-]{1,150}$/.test(ymid) ||
      ymid.startsWith(CONFIG.MONETAG_POPUP_PREFIX)
    ) {
      throw new Error("Invalid Monetag session ID.");
    }

    if (!reservationToken) {
      throw new Error("Reservation token is required.");
    }

    const registeredUser = await getRegisteredUser(db, user.id);

    if (!registeredUser?.faucetpay_email) {
      throw new Error("Register your FaucetPay email first.");
    }

    if (await hasUnresolvedPayment(db, user.id)) {
      throw new Error("You have an unresolved payment. Please wait for reconciliation.");
    }

    const now = unixTime();
    const id = randomId("monetag");
    const dayStart = utcDayStart();
    const dayEnd = dayStart + 86400;

    const results = await db.batch([
      db.prepare(`
        INSERT INTO monetag_sessions (
          id,
          telegram_id,
          ymid,
          status,
          reward_units,
          created_at,
          reservation_token,
          faucetpay_email
        )
        SELECT
          ?, ?, ?, 'PENDING', ?, ?, ?, ?
        WHERE EXISTS (
          SELECT 1
          FROM monetag_reservations
          WHERE telegram_id = ?
            AND reservation_token = ?
            AND expires_at >= ?
        )
        AND NOT EXISTS (
          SELECT 1
          FROM monetag_sessions
          WHERE ymid = ?
        )
        AND NOT EXISTS (
          SELECT 1
          FROM payments p
          INNER JOIN monetag_sessions ms ON ms.id = p.session_id
          WHERE ms.telegram_id = ?
            AND p.status IN ('PROCESSING', 'UNKNOWN')
        )
        AND (
          SELECT COUNT(*)
FROM monetag_sessions
WHERE telegram_id = ?
  AND ymid LIKE 'rapop_%'
  AND verified_at IS NOT NULL
  AND date(verified_at, 'unixepoch') = ?
        ) < ?
      `).bind(
        id,
        user.id,
        ymid,
        CONFIG.MONETAG_REWARD_UNITS,
        now,
        reservationToken,
        registeredUser.faucetpay_email,
        user.id,
        reservationToken,
        now,
        ymid,
        user.id,
        user.id,
utcDateKey(),
CONFIG.MONETAG_POPUP_DAILY_LIMIT
      ),

      db.prepare(`
        DELETE FROM monetag_reservations
        WHERE telegram_id = ?
          AND reservation_token = ?
          AND EXISTS (
            SELECT 1
            FROM monetag_sessions
            WHERE id = ?
              AND telegram_id = ?
              AND ymid = ?
              AND reservation_token = ?
          )
      `).bind(
        user.id,
        reservationToken,
        id,
        user.id,
        ymid,
        reservationToken
      )
    ]);

    if (Number(results[0]?.meta?.changes || 0) !== 1) {
      throw new Error(
        "Registration failed. Your reservation may have expired, already been used, or your daily limit may have been reached."
      );
    }

    return jsonResponse({
      ok: true,
      registered: true,
      ymid,
      session_id: id
    });

  } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message
    }, 400);
  }
}

// ============================================================
// MONETAG REWARDED POPUP PREPARATION
// ============================================================

async function handleMonetagPopupPrepare(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);
    const now = unixTime();

    const registeredUser = await getRegisteredUser(db, user.id);

    if (!registeredUser?.faucetpay_email) {
      return jsonResponse({
        ok: false,
        registered: false,
        error: "Register your FaucetPay email before opening ads."
      }, 403);
    }

    if (await hasUnresolvedPayment(db, user.id)) {
      return jsonResponse({
        ok: false,
        error: "You have an unresolved payment. Please wait for reconciliation."
      }, 409);
    }

    // Reuse a recent pending session.
    const existing = await db.prepare(`
      SELECT ymid, created_at
      FROM monetag_sessions
      WHERE telegram_id = ?
        AND ymid LIKE 'rapop_%'
        AND status = 'PENDING'
        AND created_at >= ?
      ORDER BY created_at DESC
      LIMIT 1
    `).bind(
      user.id,
      now - CONFIG.MONETAG_POPUP_REUSE_SECONDS
    ).first();

    const dailyCount = await getPopupDailyCount(db, user.id);
    const dailyRemaining = Math.max(
      0,
      CONFIG.MONETAG_POPUP_DAILY_LIMIT - dailyCount
    );

    if (existing) {
      return jsonResponse({
        ok: true,
        prepared: true,
        reused: true,
        ymid: existing.ymid,
        daily_count: dailyCount,
        daily_remaining: dailyRemaining,
        cooldown_seconds: CONFIG.MONETAG_POPUP_COOLDOWN_SECONDS
      });
    }

    const remaining = await getMonetagPopupCooldown(db, user.id);

    if (remaining > 0) {
  return jsonResponse({
    ok: false,
    can_watch: false,
    remaining_seconds: remaining,
    daily_count: dailyCount,
    daily_remaining: dailyRemaining,
    error: "Rewarded Popup is on cooldown."
  }, 429);
}

    if (dailyRemaining <= 0) {
      return jsonResponse({
        ok: false,
        limit_reached: true,
        daily_count: dailyCount,
        daily_remaining: 0,
        error: "Daily Rewarded Popup limit reached."
      }, 429);
    }

    const ymid = CONFIG.MONETAG_POPUP_PREFIX + crypto.randomUUID();
    const id = randomId("popup");
    const dayStart = utcDayStart();
    const dayEnd = dayStart + 86400;

    // Session and cooldown are written together.
    // The cooldown starts at preparation time.
    const results = await db.batch([
  db.prepare(`
    INSERT INTO monetag_sessions (
      id,
      telegram_id,
      ymid,
      status,
      reward_units,
      created_at,
      reservation_token,
      faucetpay_email
    )
    SELECT
      ?, ?, ?, 'PENDING', ?, ?, NULL, ?
    WHERE
      (
        SELECT COUNT(*)
        FROM monetag_sessions
        WHERE telegram_id = ?
          AND ymid LIKE 'rapop_%'
          AND verified_at IS NOT NULL
          AND date(verified_at, 'unixepoch') = ?
      ) < ?
      AND NOT EXISTS (
        SELECT 1
        FROM payments p
        INNER JOIN monetag_sessions ms ON ms.id = p.session_id
        WHERE ms.telegram_id = ?
          AND p.status IN ('PROCESSING', 'UNKNOWN')
      )
      AND NOT EXISTS (
        SELECT 1
        FROM monetag_popup_cooldowns
        WHERE telegram_id = ?
          AND finished_at > ?
      )
  `).bind(
    id,
    user.id,
    ymid,
    CONFIG.MONETAG_POPUP_REWARD_UNITS,
    now,
    registeredUser.faucetpay_email,
    user.id,
    utcDateKey(),
    CONFIG.MONETAG_POPUP_DAILY_LIMIT,
    user.id,
    user.id,
    now - CONFIG.MONETAG_POPUP_COOLDOWN_SECONDS
  )
]);

if (Number(results[0]?.meta?.changes || 0) !== 1) {
  return jsonResponse({
    ok: false,
    error: "Unable to prepare Popup session. Please check your cooldown and daily limit."
  }, 409);
}

    const updatedCount = await getPopupDailyCount(db, user.id);

    return jsonResponse({
      ok: true,
      prepared: true,
      reused: false,
      ymid,
      daily_count: updatedCount,
      daily_remaining: Math.max(
        0,
        CONFIG.MONETAG_POPUP_DAILY_LIMIT - updatedCount
      ),
      cooldown_seconds: CONFIG.MONETAG_POPUP_COOLDOWN_SECONDS
    });

  } catch (error) {
    console.error("Popup preparation error:", error);

    return jsonResponse({
      ok: false,
      error: error.message || "Unable to prepare Popup session."
    }, 400);
  }
}

// ============================================================
// MONETAG POSTBACK
// ============================================================

async function handleMonetagPostback(request, env) {
  try {
    if (!env.MONETAG_POSTBACK_SECRET) {
      throw new Error("Monetag postback secret is not configured.");
    }

    const params = new URL(request.url).searchParams;

    if (!timingSafeEqual(
      params.get("secret") || "",
      env.MONETAG_POSTBACK_SECRET
    )) {
      return jsonResponse({
        ok: false,
        error: "Unauthorized postback."
      }, 401);
    }

    const ymid = params.get("ymid") || "";
    const zone = params.get("zone_id") || "";
    const event = params.get("event_type") || "";
    const rewardType = params.get("reward_event_type") || "";
    const requestVar = params.get("request_var") || "";

    // Passive In-App Interstitials never pay rewards.
    if (requestVar === "auto") {
      return jsonResponse({
        ok: true,
        ignored: true,
        payout_status: "NOT_REWARD_ELIGIBLE"
      });
    }

    let placement;
    let expectedRewardUnits;

    if (requestVar === "rapid_ads_watch") {
      placement = "interstitial";
      expectedRewardUnits = CONFIG.MONETAG_REWARD_UNITS;
    } else if (requestVar === "12109194_rapid_ads_popup") {
      placement = "popup";
      expectedRewardUnits = CONFIG.MONETAG_POPUP_REWARD_UNITS;
    } else {
      return jsonResponse({
        ok: true,
        ignored: true,
        payout_status: "NOT_REWARD_ELIGIBLE",
        message: "Unrecognised Monetag placement."
      });
    }

    if (
      !/^[a-zA-Z0-9_-]{1,200}$/.test(ymid) ||
      zone !== CONFIG.MONETAG_ZONE_ID
    ) {
      return jsonResponse({
        ok: false,
        error: "Invalid Monetag postback details."
      }, 400);
    }

    // Both Interstitial and Popup accept valued impressions or valued clicks.
    // Each ymid can only be rewarded once.
    const eligibleEvent =
      ["impression", "click"].includes(event) &&
      rewardType === "valued";

    if (!eligibleEvent) {
      return jsonResponse({
        ok: true,
        ignored: true,
        payout_status: "NOT_REWARD_ELIGIBLE",
        message: "Event is not reward eligible."
      });
    }

    if (
      placement === "popup" &&
      !ymid.startsWith(CONFIG.MONETAG_POPUP_PREFIX)
    ) {
      return jsonResponse({
        ok: false,
        error: "Popup session ID does not match placement."
      }, 400);
    }

    if (
      placement === "interstitial" &&
      ymid.startsWith(CONFIG.MONETAG_POPUP_PREFIX)
    ) {
      return jsonResponse({
        ok: false,
        error: "Interstitial session ID does not match placement."
      }, 400);
    }

    const db = getDatabase(env);

    const session = await db.prepare(`
      SELECT
        id,
        telegram_id,
        status,
        reward_units,
        faucetpay_email,
        ymid
      FROM monetag_sessions
      WHERE ymid = ?
    `).bind(ymid).first();

    if (!session) {
      return jsonResponse({
        ok: false,
        error: "Monetag session not found."
      }, 404);
    }

    if (session.status !== "PENDING") {
  return jsonResponse({
    ok: true,
    duplicate: true,
    status: session.status,
    referral_completion_recorded: false,
    message: "This Monetag session is not eligible for referral completion."
  });
}

    if (CONFIG.PAYOUTS_ENABLED) {
  const allowedTelegramId = String(
    env.FAUCETPAY_TEST_TELEGRAM_ID || ""
  ).trim();

  if (
    !allowedTelegramId ||
    String(session.telegram_id) !== allowedTelegramId
  ) {
    // Validate the reward amount before recording a referral completion.
    const restrictedRewardUnits = Number(session.reward_units);

    if (
      !Number.isSafeInteger(restrictedRewardUnits) ||
      restrictedRewardUnits !== expectedRewardUnits
    ) {
      throw new Error("Invalid reward amount for this placement.");
    }

    // Count the genuine Monetag completion for referral purposes only.
    // This does NOT create a FaucetPay payment or change session status.
    const referralResult = await recordReferralAdCompletion(
      db,
      session.telegram_id,
      session.id,
      env
    );

    return jsonResponse({
      ok: true,
      ignored: true,
      payout_status: "TEST_RESTRICTED",
      referral_completion_recorded: referralResult.counted,
      referral_completion_count: referralResult.completion_count || 0,
      message: "Monetag completion accepted for referral tracking only. No FaucetPay payment was attempted."
    });
  }
}

    const rewardUnits = Number(session.reward_units);

    if (
      !Number.isSafeInteger(rewardUnits) ||
      rewardUnits !== expectedRewardUnits
    ) {
      throw new Error("Invalid reward amount for this placement.");
    }

    // Popup never creates an Interstitial cooldown.
    // Interstitial cooldown is started by finish_watch.
    if (placement === "interstitial") {
      await ensureMonetagCooldown(db, session);
    }

    const now = unixTime();

    if (!CONFIG.PAYOUTS_ENABLED) {
      const update = await db.prepare(`
        UPDATE monetag_sessions
        SET status = 'VERIFIED',
            verified_at = ?
        WHERE id = ?
          AND status = 'PENDING'
      `).bind(now, session.id).run();

      const updated = Number(update.meta?.changes || 0) === 1;

      if (updated) {
        await recordReferralAdCompletion(
          db,
          session.telegram_id,
          session.id,
          env
        );
      }

      return jsonResponse({
        ok: true,
        verified: updated,
        payout_status: "DISABLED"
      });
    }

    const paymentResult = await sendFaucetPayPayment(
      db,
      env,
      session
    );

    if (
      paymentResult.status === "PROCESSING" ||
      paymentResult.status === "DUPLICATE"
    ) {
      return jsonResponse({
        ok: true,
        duplicate: true,
        payout_status: paymentResult.status,
        message: "A payment attempt already exists. No second payment was sent."
      });
    }

    if (paymentResult.status === "PAID") {
      const update = await db.prepare(`
        UPDATE monetag_sessions
        SET status = 'PAID',
            verified_at = COALESCE(verified_at, ?),
            paid_at = ?
        WHERE id = ?
          AND status = 'PENDING'
      `).bind(now, now, session.id).run();

      const updated = Number(update.meta?.changes || 0) === 1;

      if (updated) {
        await recordReferralAdCompletion(
          db,
          session.telegram_id,
          session.id,
          env
        );
      }

      return jsonResponse({
        ok: true,
        verified: updated,
        payout_status: "PAID",
        payout_id: paymentResult.payout_id || null
      });
    }

    if (paymentResult.status === "UNKNOWN") {
      const update = await db.prepare(`
        UPDATE monetag_sessions
        SET status = 'UNKNOWN',
            verified_at = COALESCE(verified_at, ?)
        WHERE id = ?
          AND status = 'PENDING'
      `).bind(
        now,
        session.id
      ).run();

      const updated = Number(update.meta?.changes || 0) === 1;

      if (updated) {
        await recordReferralAdCompletion(
          db,
          session.telegram_id,
          session.id,
          env
        );
      }

      return jsonResponse({
        ok: true,
        verified: updated,
        payout_status: "UNKNOWN",
        message: "Payment outcome is uncertain. Reconciliation is required. No retry was attempted."
      }, 202);
    }

    if (paymentResult.status === "FAILED") {
      const update = await db.prepare(`
        UPDATE monetag_sessions
        SET status = 'FAILED',
            verified_at = ?
        WHERE id = ?
          AND status = 'PENDING'
      `).bind(now, session.id).run();

      const updated = Number(update.meta?.changes || 0) === 1;

      if (updated) {
        await recordReferralAdCompletion(
          db,
          session.telegram_id,
          session.id,
          env
        );
      }

      return jsonResponse({
        ok: true,
        verified: updated,
        payout_status: "FAILED",
        message: "Payment failed. No retry will be attempted."
      });
    }

    return jsonResponse({
      ok: false,
      verified: true,
      payout_status: "UNKNOWN",
      error: "Unexpected payment status. No retry was attempted."
    }, 500);

  } catch (error) {
    console.error("Monetag postback error:", error);

    return jsonResponse({
      ok: false,
      error: "Postback processing failed."
    }, 400);
  }
}

// ============================================================
// LITEBITS VERIFIED CALLBACK — SAFE MODE
// Records verified events and pending rewards.
// DOES NOT SEND FAUCETPAY PAYMENTS.
// ============================================================

function bytesToBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function handleLiteBitsCallback(request, env) {
  try {
    if (!env.LITEBITS_CALLBACK_SECRET) {
      console.error("LITEBITS_CALLBACK_SECRET is missing.");

      return jsonResponse({
        ok: false,
        error: "Callback authentication is not configured."
      }, 500);
    }

    // --------------------------------------------------------
    // 1. Read the exact raw body.
    // Never parse and re-serialize before signature checking.
    // --------------------------------------------------------

    const rawBody = await request.text();

    if (!rawBody || rawBody.length > 32768) {
      return jsonResponse({
        ok: false,
        error: "Invalid callback body."
      }, 400);
    }

    // --------------------------------------------------------
    // 2. Read LiteBits signature headers.
    // --------------------------------------------------------

    const timestamp = request.headers.get("x-lba-timestamp") || "";
    const headerEventId = request.headers.get("x-lba-event-id") || "";
    const deliveryId = request.headers.get("x-lba-delivery-id") || "";
    const receivedSignature = request.headers.get("x-lba-signature") || "";

    if (
      !/^\d{1,12}$/.test(timestamp) ||
      !headerEventId ||
      headerEventId.length > 128 ||
      !deliveryId ||
      deliveryId.length > 128 ||
      !/^[A-Za-z0-9_-]+$/.test(receivedSignature)
    ) {
      return jsonResponse({
        ok: false,
        error: "Missing or invalid callback headers."
      }, 400);
    }

    // --------------------------------------------------------
    // 3. Verify timestamp freshness.
    // Maximum permitted clock difference: 300 seconds.
    // --------------------------------------------------------

    const timestampNumber = Number(timestamp);
    const now = unixTime();

    if (
      !Number.isSafeInteger(timestampNumber) ||
      timestampNumber > now + 300 ||
      now - timestampNumber > 300
    ) {
      return jsonResponse({
        ok: false,
        error: "Callback timestamp expired."
      }, 401);
    }

    // --------------------------------------------------------
    // 4. Verify HMAC-SHA256 over timestamp + raw body.
    // --------------------------------------------------------

    const signingMessage = `${timestamp}.${rawBody}`;

    const expectedSignature = bytesToBase64Url(
      await hmacSha256(
        new TextEncoder().encode(env.LITEBITS_CALLBACK_SECRET),
        signingMessage
      )
    );

    if (!timingSafeEqual(expectedSignature, receivedSignature)) {
      console.error("LiteBits callback signature verification failed.");

      return jsonResponse({
        ok: false,
        error: "Invalid callback signature."
      }, 401);
    }

    // --------------------------------------------------------
    // 5. Parse JSON only after signature verification.
    // --------------------------------------------------------

    let payload;

    try {
      payload = JSON.parse(rawBody);
    } catch {
      return jsonResponse({
        ok: false,
        error: "Invalid callback JSON."
      }, 400);
    }

    // --------------------------------------------------------
    // 6. Validate callback event and identifiers.
    // --------------------------------------------------------

    const eventId = String(payload.event_id || "");
    const placementId = String(payload.placement_id || "");
    const eventType = String(payload.event || "");

    if (
      eventType !== "impression.verified" ||
      !eventId ||
      eventId.length > 128 ||
      eventId !== headerEventId
    ) {
      return jsonResponse({
        ok: false,
        error: "Invalid or mismatched LiteBits event."
      }, 400);
    }

    if (placementId !== CONFIG.LITEBITS_PLACEMENT_ID) {
      return jsonResponse({
        ok: false,
        error: "Unrecognised LiteBits placement."
      }, 400);
    }

    const telegramId = payload.telegram_user_id;

    if (
      !Number.isSafeInteger(telegramId) ||
      telegramId <= 0
    ) {
      return jsonResponse({
        ok: false,
        error: "Invalid Telegram user ID."
      }, 400);
    }

    const earningSats = payload.earning;

    if (
      !Number.isSafeInteger(earningSats) ||
      earningSats < 0
    ) {
      return jsonResponse({
        ok: false,
        error: "Invalid LiteBits earning amount."
      }, 400);
    }

    // --------------------------------------------------------
    // 7. Validate occurred_at.
    // --------------------------------------------------------

    let occurredAt = null;
    let eventDay = utcDateKey();

    if (payload.occurred_at !== undefined && payload.occurred_at !== null) {
      if (typeof payload.occurred_at !== "string") {
        return jsonResponse({
          ok: false,
          error: "Invalid event timestamp."
        }, 400);
      }

      const occurredMilliseconds = Date.parse(payload.occurred_at);

      if (!Number.isFinite(occurredMilliseconds)) {
        return jsonResponse({
          ok: false,
          error: "Invalid event timestamp."
        }, 400);
      }

      occurredAt = new Date(occurredMilliseconds).toISOString();
      eventDay = occurredAt.slice(0, 10);
    }

    // --------------------------------------------------------
    // 8. Require an existing Rapid Ads user.
    // The LiteBits event table has a foreign key to users.
    // --------------------------------------------------------

    const db = getDatabase(env);
    const telegramIdString = String(telegramId);

    const registeredUser = await getRegisteredUser(
      db,
      telegramIdString
    );

    if (!registeredUser) {
      // Acknowledge the valid callback so LiteBits does not
      // repeatedly retry an event for an unregistered account.
      console.warn(
        "LiteBits event ignored: Telegram user is not registered.",
        eventId
      );

      return jsonResponse({
        ok: true,
        ignored: true,
        reason: "USER_NOT_REGISTERED"
      });
    }

    // --------------------------------------------------------
    // 9. Prepare event and reward records.
    // No FaucetPay request is made in this handler.
    // --------------------------------------------------------

    const nowSeconds = unixTime();
    const rewardId = randomId("litebits_reward");

    const eligible =
      earningSats >= CONFIG.LITEBITS_MINIMUM_EARNING_SATS;

    // --------------------------------------------------------
    // 10. Insert event, create reward if eligible, and update
    // event status in one transactional D1 batch.
    //
    // Repeated event IDs cannot create duplicate rewards.
    // --------------------------------------------------------

    const statements = [
      db.prepare(`
        INSERT OR IGNORE INTO litebits_events (
          event_id,
          delivery_id,
          placement_id,
          telegram_id,
          earning_sats,
          occurred_at,
          event_day,
          processing_status,
          received_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, 'RECEIVED', ?)
      `).bind(
        eventId,
        deliveryId,
        placementId,
        telegramIdString,
        earningSats,
        occurredAt,
        eventDay,
        nowSeconds
      ),

      db.prepare(`
        INSERT INTO litebits_rewards (
          id,
          event_id,
          telegram_id,
          earning_sats,
          minimum_earning_sats,
          amount_units,
          currency,
          status,
          created_at,
          updated_at
        )
        SELECT
          ?,
          event_id,
          telegram_id,
          earning_sats,
          ?,
          ?,
          'USDT',
          'PENDING',
          ?,
          ?
        FROM litebits_events
        WHERE event_id = ?
          AND processing_status = 'RECEIVED'
          AND earning_sats >= ?
          AND NOT EXISTS (
            SELECT 1
            FROM litebits_rewards
            WHERE event_id = ?
          )
      `).bind(
        rewardId,
        CONFIG.LITEBITS_MINIMUM_EARNING_SATS,
        CONFIG.LITEBITS_REWARD_UNITS,
        nowSeconds,
        nowSeconds,
        eventId,
        CONFIG.LITEBITS_MINIMUM_EARNING_SATS,
        eventId
      ),

      db.prepare(`
        UPDATE litebits_events
        SET processing_status = CASE
          WHEN EXISTS (
            SELECT 1
            FROM litebits_rewards
            WHERE litebits_rewards.event_id = litebits_events.event_id
          )
          THEN 'REWARD_CREATED'
          ELSE 'BELOW_THRESHOLD'
        END
        WHERE event_id = ?
          AND processing_status = 'RECEIVED'
      `).bind(eventId)
    ];

    const results = await db.batch(statements);

    const eventInserted = Number(
      results[0]?.meta?.changes || 0
    );

    // --------------------------------------------------------
    // 11. Handle duplicate callbacks safely.
    // --------------------------------------------------------

    if (eventInserted !== 1) {
      return jsonResponse({
        ok: true,
        duplicate: true,
        event_id: eventId,
        message: "This LiteBits event has already been processed."
      });
    }

    const rewardCreated = Number(
      results[1]?.meta?.changes || 0
    );

    // --------------------------------------------------------
    // 12. Confirm the result.
    // --------------------------------------------------------

    if (eligible && rewardCreated !== 1) {
      console.error(
        "LiteBits eligible event did not create its reward.",
        eventId
      );

      return jsonResponse({
        ok: false,
        error: "Reward recording failed."
      }, 500);
    }

    if (!eligible) {
      return jsonResponse({
        ok: true,
        recorded: true,
        eligible: false,
        event_id: eventId,
        earning_sats: earningSats,
        minimum_earning_sats: CONFIG.LITEBITS_MINIMUM_EARNING_SATS,
        reward_created: false,
        payout_status: "NOT_APPLICABLE"
      });
    }

    return jsonResponse({
      ok: true,
      recorded: true,
      eligible: true,
      event_id: eventId,
      earning_sats: earningSats,
      reward_created: true,
      reward_amount_units: CONFIG.LITEBITS_REWARD_UNITS,
      reward_currency: "USDT",
      reward_status: "PENDING",
      payout_status: "DISABLED",
      message: "Verified LiteBits reward recorded. No payment has been sent."
    });

  } catch (error) {
    console.error("LiteBits callback error:", error);

    return jsonResponse({
      ok: false,
      error: "LiteBits callback processing failed."
    }, 500);
  }
 }

// ============================================================
// REFERRAL DASHBOARD — READ ONLY
// ============================================================

async function handleReferralDashboard(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);

    await requireChannelAccess(db, env, user.id);

    const summary = await db.prepare(`
      SELECT
        COUNT(*) AS total_referrals,
        SUM(CASE WHEN status = 'PENDING' THEN 1 ELSE 0 END)
          AS pending_referrals,
        SUM(CASE WHEN status = 'QUALIFIED' THEN 1 ELSE 0 END)
          AS qualified_referrals
      FROM referrals
      WHERE referrer_telegram_id = ?
    `).bind(user.id).first();

    const referralRows = await db.prepare(`
      SELECT
        r.id,
        r.referred_telegram_id,
        r.created_at,
        r.status,
        r.qualified_at,

        (
          SELECT COUNT(*)
          FROM referral_ad_completions c
          WHERE c.referral_id = r.id
        ) AS completion_count,

        rr.amount_units,
        rr.currency,
        rr.status AS reward_status,
        rr.created_at AS reward_created_at,
        rr.updated_at AS reward_updated_at,
        rr.faucetpay_reference

      FROM referrals r

      LEFT JOIN referral_rewards rr
        ON rr.referral_id = r.id

      WHERE r.referrer_telegram_id = ?

      ORDER BY r.created_at DESC
      LIMIT 100
    `).bind(user.id).all();

    const rewards = await db.prepare(`
      SELECT
        id,
        referred_telegram_id,
        amount_units,
        currency,
        status,
        created_at,
        updated_at,
        faucetpay_reference
      FROM referral_rewards
      WHERE referrer_telegram_id = ?
      ORDER BY created_at DESC
      LIMIT 100
    `).bind(user.id).all();

    return jsonResponse({
      ok: true,

      referral_link:
        `https://t.me/rapidads_bot?start=${user.id}`,

      reward_per_qualified_referral: "0.001",
      currency: "USDT",
      required_completions: 5,

      summary: {
        total_referrals:
          Number(summary?.total_referrals || 0),

        pending_referrals:
          Number(summary?.pending_referrals || 0),

        qualified_referrals:
          Number(summary?.qualified_referrals || 0)
      },

      referrals: (referralRows.results || []).map(row => ({
        referred_telegram_id: String(row.referred_telegram_id),
        created_at: Number(row.created_at || 0),
        status: row.status,
        qualified_at: row.qualified_at
          ? Number(row.qualified_at)
          : null,

        completion_count: Math.min(
          5,
          Number(row.completion_count || 0)
        ),

        required_completions: 5,

        reward: row.amount_units == null
          ? null
          : {
              amount_units: Number(row.amount_units),
              amount_usdt:
                Number(row.amount_units) / 100000000,
              currency: row.currency,
              status: row.reward_status,
              created_at: Number(row.reward_created_at || 0),
              updated_at: Number(row.reward_updated_at || 0),
              faucetpay_reference:
                row.faucetpay_reference || null
            }
      })),

      rewards: (rewards.results || []).map(row => ({
        id: row.id,
        referred_telegram_id: String(row.referred_telegram_id),
        amount_units: Number(row.amount_units),
        amount_usdt:
          Number(row.amount_units) / 100000000,
        currency: row.currency,
        status: row.status,
        created_at: Number(row.created_at || 0),
        updated_at: Number(row.updated_at || 0),
        faucetpay_reference:
          row.faucetpay_reference || null
      }))
    });

  } catch (error) {
    console.error("Referral dashboard error:", error);

    return jsonResponse({
      ok: false,
      error: "Unable to load referral dashboard."
    }, 400);
  }
}

// ============================================================
// PAYMENT HISTORY
// ============================================================

async function handlePaymentHistory(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);

    await requireChannelAccess(db, env, user.id);

    const payments = await db.prepare(`
      SELECT *
      FROM (
        SELECT
          p.id,
          p.amount_units,
          p.currency,
          p.status,
          p.faucetpay_reference,
          ms.ymid AS ymid,
          p.created_at,
          p.updated_at, 
          CASE
            WHEN EXISTS (
              SELECT 1
              FROM tbc_daily_claims t
              WHERE t.payment_id = p.id
            )
            THEN 'Daily Bonus'
            ELSE 'Monetag'
          END AS source
        FROM payments p
        LEFT JOIN monetag_sessions ms
       ON ms.id = p.session_id
       WHERE p.telegram_id = ?

        UNION ALL

        SELECT
          id,
          amount_units,
          currency,
          status,
          faucetpay_reference,
          NULL AS session_id,
          created_at,
          updated_at,
          'TELEMONIX' AS source
        FROM telemonix_promo_claims
        WHERE telegram_id = ?
      )
      ORDER BY created_at DESC
      LIMIT 50
    `).bind(user.id, user.id).all();

    return jsonResponse({
      ok: true,
      payments: payments.results || []
    });

  } catch (error) {
    console.error("Payment history error:", error);

    return jsonResponse({
      ok: false,
      error: "Unable to retrieve payment history."
    }, 400);
  }
}

// ============================================================
// PAYMENT STATUS
// ============================================================

async function handlePaymentStatus(request, env) {
  try {
    const { body, user } = await authenticateRequest(request, env);
    const ymid = String(body.ymid || "").trim();

    if (!ymid || ymid.length > 200) {
      return jsonResponse({
        ok: false,
        error: "Invalid ad session ID."
      }, 400);
    }

    const db = getDatabase(env);
    await requireChannelAccess(db, env, user.id);

    const payment = await db.prepare(`
      SELECT
        ms.ymid,
        ms.status AS session_status,
        p.id AS payment_id,
        p.amount_units,
        p.currency,
        p.status AS payment_status,
        p.faucetpay_reference,
        p.updated_at AS payment_updated_at
      FROM monetag_sessions ms
      LEFT JOIN payments p
        ON p.session_id = ms.id
      WHERE ms.ymid = ?
        AND ms.telegram_id = ?
      LIMIT 1
    `).bind(ymid, user.id).first();

    if (!payment) {
      return jsonResponse({
        ok: true,
        status: "NOT_FOUND",
        message: "Ad session not found."
      });
    }

    let paymentStatus = payment.payment_status;

    // Strict 30-second UNKNOWN timeout.
    if (
      paymentStatus === "UNKNOWN" &&
      payment.payment_id &&
      Number.isFinite(Number(payment.payment_updated_at))
    ) {
      const now = unixTime();
      const unknownSince = Number(payment.payment_updated_at);
      const elapsed = now - unknownSince;

      if (elapsed >= 30) {
        const update = await db.prepare(`
          UPDATE payments
          SET status = 'FAILED',
              updated_at = ?
          WHERE id = ?
            AND status = 'UNKNOWN'
            AND updated_at = ?
        `).bind(
          now,
          payment.payment_id,
          unknownSince
        ).run();

        if (Number(update.meta?.changes || 0) === 1) {
          paymentStatus = "FAILED";

          console.log(
            "FaucetPay UNKNOWN payment automatically marked FAILED:",
            payment.payment_id
          );
        } else {
          // Another request may have changed the payment status.
          const latest = await db.prepare(`
            SELECT status
            FROM payments
            WHERE id = ?
          `).bind(payment.payment_id).first();

          paymentStatus = latest?.status || "UNKNOWN";
        }
      }
    }

    const responseData = {
      ok: true,
      status: paymentStatus || payment.session_status || "WAITING",
      amount_units: payment.amount_units || null,
      currency: payment.currency || null,
      faucetpay_reference: payment.faucetpay_reference || null
    };

    // Include the latest daily count for Popup sessions.
    if (ymid.startsWith("rapop_")) {
      const dailyCount = await getPopupDailyCount(db, user.id);

      responseData.daily_count = dailyCount;
      responseData.daily_remaining = Math.max(0, 50 - dailyCount);
    }

    return jsonResponse(responseData);

  } catch (error) {
    console.error("Payment status error:", error);

    return jsonResponse({
      ok: false,
      error: "Unable to check payment status."
    }, 400);
  }
}

// ============================================================
// FAUCETPAY PAYMENT
// ============================================================

async function sendFaucetPayPayment(db, env, session) {
  if (!CONFIG.PAYOUTS_ENABLED) {
    return {
      ok: false,
      status: "DISABLED"
    };
  }

  const email = String(session?.faucetpay_email || "")
    .trim()
    .toLowerCase();

  const rewardUnits = Number(session?.reward_units);

  if (
    !email ||
    !session?.id ||
    !session?.telegram_id ||
    !Number.isSafeInteger(rewardUnits) ||
    rewardUnits <= 0
  ) {
    return {
      ok: false,
      status: "FAILED",
      error: "Invalid payment details."
    };
  }

  const now = unixTime();
  const paymentId = randomId("payment");
  const idempotencyKey = `rapid-ads-${session.id}`;

  // Claim the session's single permitted payment attempt.
  const inserted = await db.prepare(`
    INSERT INTO payments (
      id,
      telegram_id,
      faucetpay_email,
      amount_units,
      currency,
      status,
      idempotency_key,
      session_id,
      created_at,
      updated_at
    )
    VALUES (?, ?, ?, ?, ?, 'PROCESSING', ?, ?, ?, ?)
    ON CONFLICT(session_id) WHERE session_id IS NOT NULL DO NOTHING
  `).bind(
    paymentId,
    session.telegram_id,
    email,
    rewardUnits,
    CONFIG.MONETAG_REWARD_CURRENCY,
    idempotencyKey,
    session.id,
    now,
    now
  ).run();

  if (Number(inserted.meta?.changes || 0) !== 1) {
    const existing = await db.prepare(`
      SELECT status, faucetpay_reference
      FROM payments
      WHERE session_id = ?
    `).bind(session.id).first();

    return {
      ok: existing?.status === "PAID",
      status: existing?.status || "DUPLICATE",
      payout_id: existing?.faucetpay_reference || null
    };
  }

  try {
    if (!env.FAUCETPAY_API_KEY) {
      await db.prepare(`
        UPDATE payments
        SET status = 'FAILED',
            updated_at = ?
        WHERE id = ?
          AND session_id = ?
          AND status = 'PROCESSING'
      `).bind(unixTime(), paymentId, session.id).run();

      return {
        ok: false,
        status: "FAILED",
        error: "FaucetPay API key is not configured."
      };
    }

    // Exactly one outbound payment request. Do not retry.
    const response = await fetch(
      `${CONFIG.FAUCETPAY_API_BASE}/send`,
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${env.FAUCETPAY_API_KEY}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          idempotency_key: idempotencyKey,
          to: email,
          amount: rewardUnits,
          currency: CONFIG.MONETAG_REWARD_CURRENCY
        }),
        signal: AbortSignal.timeout(15000)
      }
    );

    let result;

    try {
      result = await response.json();
    } catch {
      result = null;
    }

    if (
      response.ok &&
      result?.success === true &&
      result.data?.payout_id
    ) {
      const payoutId = String(result.data.payout_id);

      const update = await db.prepare(`
        UPDATE payments
        SET status = 'PAID',
            faucetpay_reference = ?,
            updated_at = ?
        WHERE id = ?
          AND session_id = ?
          AND status = 'PROCESSING'
      `).bind(
        payoutId,
        unixTime(),
        paymentId,
        session.id
      ).run();

      if (Number(update.meta?.changes || 0) !== 1) {
        throw new Error(
          "FaucetPay confirmed payment, but D1 did not record PAID."
        );
      }

      return {
        ok: true,
        status: "PAID",
        payout_id: payoutId
      };
    }

    await db.prepare(`
      UPDATE payments
      SET status = 'UNKNOWN',
          updated_at = ?
      WHERE id = ?
        AND session_id = ?
        AND status = 'PROCESSING'
    `).bind(
      unixTime(),
      paymentId,
      session.id
    ).run();

    return {
      ok: false,
      status: "UNKNOWN",
      error: "Payment outcome requires reconciliation."
    };

  } catch (error) {
    console.error("FaucetPay payment error:", error);

    // The request may have reached FaucetPay. Never retry it.
    try {
      await db.prepare(`
        UPDATE payments
        SET status = 'UNKNOWN',
            updated_at = ?
        WHERE id = ?
          AND session_id = ?
          AND status = 'PROCESSING'
      `).bind(
        unixTime(),
        paymentId,
        session.id
      ).run();

    } catch (databaseError) {
      console.error(
        "Could not record uncertain FaucetPay payment:",
        databaseError
      );
    }

    return {
      ok: false,
      status: "UNKNOWN",
      error: "Payment outcome is uncertain. Reconciliation is required."
    };
  }
 }

// ============================================================
// RAPID ADS DAILY BONUS — TBC AUTHENTICATED CALLBACK
// ============================================================

async function verifyTbcSignature(request, rawBody, env) {
  const secret = env.TBC_SHARED_SECRET;

  if (!secret) {
    throw new Error("TBC shared secret is not configured.");
  }

  const timestamp =
    request.headers.get("X-RapidAds-Timestamp") || "";

  const receivedSignature =
    request.headers.get("X-RapidAds-Signature") || "";

  if (!/^\d{10}$/.test(timestamp)) {
    throw new Error("Invalid TBC request timestamp.");
  }

  const requestTime = Number(timestamp);

  if (Math.abs(unixTime() - requestTime) > 300) {
    throw new Error("TBC request has expired.");
  }

  if (!/^[a-f0-9]{64}$/i.test(receivedSignature)) {
    throw new Error("Invalid TBC request signature.");
  }

  let body;

  try {
    body = JSON.parse(rawBody);
  } catch {
    throw new Error("Invalid JSON request.");
  }

  const telegramId = String(body.telegram_id || "");
  const claimId = String(body.claim_id || "");

  if (!/^\d{1,20}$/.test(telegramId)) {
    throw new Error("Invalid Telegram ID.");
  }

  // Both TBC and Cloudflare construct exactly the same
  // canonical message, independent of JSON formatting.
  let message;

  if (claimId) {
    if (!/^tbc_[a-f0-9-]{36}$/i.test(claimId)) {
      throw new Error("Invalid challenge ID.");
    }

    message = `${timestamp}.${telegramId}.${claimId}`;
  } else {
    message = `${timestamp}.${telegramId}`;
  }

  const expectedSignature = bytesToHex(
    await hmacSha256(
      new TextEncoder().encode(secret),
      message
    )
  );

  if (!timingSafeEqual(
    expectedSignature.toLowerCase(),
    receivedSignature.toLowerCase()
  )) {
    throw new Error("TBC request authentication failed.");
  }

  return true;
}

async function verifyReferralSignature(request, rawBody, env) {
  const secret = env.REFERRAL_API_SECRET;

  if (!secret) {
    throw new Error("Referral API secret is not configured.");
  }

  const timestamp =
    request.headers.get("X-RapidAds-Timestamp") || "";

  const receivedSignature =
    request.headers.get("X-RapidAds-Signature") || "";

  if (!/^\d{10}$/.test(timestamp)) {
    throw new Error("Invalid referral request timestamp.");
  }

  if (Math.abs(unixTime() - Number(timestamp)) > 300) {
    throw new Error("Referral request has expired.");
  }

  if (!/^[a-f0-9]{64}$/i.test(receivedSignature)) {
    throw new Error("Invalid referral request signature.");
  }

  let body;

  try {
    body = JSON.parse(rawBody);
  } catch {
    throw new Error("Invalid JSON request.");
  }

  const referredId = String(body.referred_telegram_id || "");
  const referrerId = String(body.referrer_telegram_id || "");

  if (
    !/^\d{1,20}$/.test(referredId) ||
    !/^\d{1,20}$/.test(referrerId)
  ) {
    throw new Error("Invalid referral Telegram ID.");
  }

  if (referredId === referrerId) {
    throw new Error("Self-referrals are not allowed.");
  }

  const message =
    `${timestamp}.${referredId}.${referrerId}`;

  const expectedSignature = bytesToHex(
    await hmacSha256(
      new TextEncoder().encode(secret),
      message
    )
  );

  if (!timingSafeEqual(
    expectedSignature.toLowerCase(),
    receivedSignature.toLowerCase()
  )) {
    throw new Error("Referral request authentication failed.");
  }

  return true;
}

async function finalizePendingReferralsForUser(db, telegramId) {
  const pending = await db.prepare(`
    SELECT
      referred_telegram_id,
      referrer_telegram_id,
      created_at
    FROM pending_referrals
    WHERE referred_telegram_id = ?
       OR referrer_telegram_id = ?
  `).bind(
    String(telegramId),
    String(telegramId)
  ).all();

  for (const referral of pending.results || []) {
    const referredId = String(referral.referred_telegram_id);
    const referrerId = String(referral.referrer_telegram_id);

    if (referredId === referrerId) {
      continue;
    }

    const accounts = await db.prepare(`
      SELECT telegram_id
      FROM users
      WHERE telegram_id IN (?, ?)
    `).bind(
      referredId,
      referrerId
    ).all();

    if ((accounts.results || []).length !== 2) {
      continue;
    }

    const referralId = crypto.randomUUID();

    await db.batch([
      db.prepare(`
        INSERT OR IGNORE INTO referrals (
          id,
          referrer_telegram_id,
          referred_telegram_id,
          created_at,
          status
        )
        VALUES (?, ?, ?, ?, 'PENDING')
      `).bind(
        referralId,
        referrerId,
        referredId,
        Number(referral.created_at)
      ),

      db.prepare(`
        DELETE FROM pending_referrals
        WHERE referred_telegram_id = ?
      `).bind(referredId)
    ]);
  }
}


async function handleRegisterReferral(request, env) {
  try {
    const rawBody = await request.text();

    await verifyReferralSignature(
      request,
      rawBody,
      env
    );

    const body = JSON.parse(rawBody);

    const referredId = String(body.referred_telegram_id);
    const referrerId = String(body.referrer_telegram_id);

    const db = getDatabase(env);
    const now = unixTime();

    // Preserve any referral already recorded for this user.
    const existingReferral = await db.prepare(`
      SELECT id
      FROM referrals
      WHERE referred_telegram_id = ?
    `).bind(referredId).first();

    if (existingReferral) {
      return jsonResponse({
        ok: true,
        recorded: true,
        already_recorded: true
      });
    }

    // INSERT OR IGNORE preserves the first pending attribution.
    await db.prepare(`
      INSERT OR IGNORE INTO pending_referrals (
        referred_telegram_id,
        referrer_telegram_id,
        created_at
      )
      VALUES (?, ?, ?)
    `).bind(
      referredId,
      referrerId,
      now
    ).run();

    // Finalize immediately if both accounts are already registered.
    await finalizePendingReferralsForUser(
      db,
      referredId
    );

    const finalized = await db.prepare(`
      SELECT id
      FROM referrals
      WHERE referred_telegram_id = ?
    `).bind(referredId).first();

    return jsonResponse({
      ok: true,
      recorded: true,
      finalized: Boolean(finalized)
    });

  } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message
    }, 400);
  }
}

async function handleDailyBonusAccess(request, env) {
  const db = getDatabase(env);
  const rawBody = await request.text();

  if (!rawBody || rawBody.length > 5000) {
    return jsonResponse({
      ok: false,
      eligible: false,
      error: "Invalid request body."
    }, 400);
  }

  try {
    await verifyTbcSignature(request, rawBody, env);
  } catch (error) {
    return jsonResponse({
      ok: false,
      eligible: false,
      error: "Request authentication failed."
    }, 401);
  }

  let body;

  try {
    body = JSON.parse(rawBody);
  } catch {
    return jsonResponse({
      ok: false,
      eligible: false,
      error: "Invalid JSON."
    }, 400);
  }

  const telegramId = String(body.telegram_id || "");

  if (!/^\d{1,20}$/.test(telegramId)) {
    return jsonResponse({
      ok: false,
      eligible: false,
      error: "Invalid Telegram ID."
    }, 400);
  }

  try {
    // Verify official Telegram channel membership.
    await requireChannelAccess(db, env, telegramId);

    // Verify FaucetPay registration.
    const user = await getRegisteredUser(db, telegramId);

    if (!user || !validFaucetPayEmail(user.faucetpay_email)) {
      return jsonResponse({
        ok: true,
        eligible: false,
        error: "Register your FaucetPay email first."
      });
    }

    // Block unresolved payments.
    if (await hasUnresolvedPayment(db, telegramId)) {
      return jsonResponse({
        ok: true,
        eligible: false,
        error: "An earlier payment requires reconciliation."
      });
    }

    // Check payout availability.
    if (!CONFIG.PAYOUTS_ENABLED) {
      return jsonResponse({
        ok: true,
        eligible: false,
        error: "Payouts are temporarily disabled."
      });
    }

    // Check whether today's bonus has already been claimed.
    const claimDay = utcDateKey();

    const existingClaim = await db.prepare(`
      SELECT id, status
      FROM tbc_daily_claims
      WHERE telegram_id = ?
        AND claim_day = ?
      LIMIT 1
    `).bind(telegramId, claimDay).first();

    if (existingClaim) {
      return jsonResponse({
        ok: true,
        eligible: false,
        error: "Today's Daily Bonus has already been claimed."
      });
    }

    return jsonResponse({
      ok: true,
      eligible: true,
      amount: "0.0002",
      currency: "USDT"
    });

  } catch (error) {
    console.error("Daily Bonus access error:", error);

    return jsonResponse({
      ok: false,
      eligible: false,
      error: "Unable to verify Daily Bonus eligibility."
    }, 500);
  }
}

// ============================================================
// DAILY BONUS — ISSUE ONE-USE CLAIM CHALLENGE
// ============================================================

async function handleDailyBonusChallenge(request, env) {
  const db = getDatabase(env);
  const rawBody = await request.text();

  if (!rawBody || rawBody.length > 5000) {
    return jsonResponse({
      ok: false,
      error: "Invalid request body."
    }, 400);
  }

  try {
    await verifyTbcSignature(request, rawBody, env);
  } catch (error) {
    return jsonResponse({
      ok: false,
      error: "Request authentication failed."
    }, 401);
  }

  let body;

  try {
    body = JSON.parse(rawBody);
  } catch {
    return jsonResponse({
      ok: false,
      error: "Invalid JSON."
    }, 400);
  }

  const telegramId = String(body.telegram_id || "");

  if (!/^\d{1,20}$/.test(telegramId)) {
    return jsonResponse({
      ok: false,
      error: "Invalid Telegram ID."
    }, 400);
  }

  try {
    await requireChannelAccess(db, env, telegramId);

    const user = await getRegisteredUser(db, telegramId);

    if (!user || !validFaucetPayEmail(user.faucetpay_email)) {
      return jsonResponse({
        ok: false,
        error: "Register your FaucetPay email first."
      }, 200);
    }

    if (await hasUnresolvedPayment(db, telegramId)) {
      return jsonResponse({
        ok: false,
        error: "An earlier payment requires reconciliation."
      }, 200);
    }

    if (!CONFIG.PAYOUTS_ENABLED) {
      return jsonResponse({
        ok: false,
        error: "Payouts are temporarily disabled."
      }, 200);
    }

    const now = unixTime();
    const claimDay = utcDateKey();

    const existingClaim = await db.prepare(`
      SELECT id, status
      FROM tbc_daily_claims
      WHERE telegram_id = ?
        AND claim_day = ?
      LIMIT 1
    `).bind(telegramId, claimDay).first();

    if (existingClaim && String(existingClaim.status).toUpperCase() !== "FAILED") {
      return jsonResponse({
        ok: false,
        error: "Today's Daily Bonus has already been claimed."
      }, 200);
    }

    const challengeId = randomId("tbc");
    const expiresAt = now + 300;

    // Invalidate any older unused challenges before issuing
    // the new one. Both operations run in the same D1 batch.
    await db.batch([
      db.prepare(`
        UPDATE tbc_daily_challenges
        SET consumed_at = ?
        WHERE telegram_id = ?
          AND consumed_at IS NULL
      `).bind(now, telegramId),

      db.prepare(`
        INSERT INTO tbc_daily_challenges (
          id,
          telegram_id,
          expires_at,
          consumed_at,
          created_at
        )
        VALUES (?, ?, ?, NULL, ?)
      `).bind(
        challengeId,
        telegramId,
        expiresAt,
        now
      )
    ]);

    return jsonResponse({
      ok: true,
      challenge_id: challengeId,
      expires_at: expiresAt,
      amount: "0.0002",
      currency: "USDT"
    });

  } catch (error) {
    console.error("Daily Bonus challenge error:", error);

    return jsonResponse({
      ok: false,
      error: "Unable to issue Daily Bonus challenge."
    }, 500);
  }
}

async function handleDailyBonusClaim(request, env) {
  const db = getDatabase(env);

  // Read the raw body first. Signature verification must use
  // the exact bytes/text sent by the TBC bot.
  const rawBody = await request.text();

  if (!rawBody || rawBody.length > 5000) {
    return jsonResponse({
      ok: false,
      error: "Invalid request body."
    }, 400);
  }

  try {
    await verifyTbcSignature(request, rawBody, env);
  } catch (error) {
    return jsonResponse({
      ok: false,
      error: error.message
    }, 401);
  }

  let body;

  try {
    body = JSON.parse(rawBody);
  } catch {
    return jsonResponse({
      ok: false,
      error: "Invalid JSON."
    }, 400);
  }

  const telegramId = String(body.telegram_id || "");
  const claimId = String(body.claim_id || "");

  if (
    !/^\d{1,20}$/.test(telegramId) ||
    !/^tbc_[a-f0-9-]{36}$/i.test(claimId)
  ) {
    return jsonResponse({
      ok: false,
      error: "Invalid claim details."
    }, 400);
  }

  try {
    await requireChannelAccess(db, env, telegramId);

    const user = await getRegisteredUser(db, telegramId);

    if (!user || !validFaucetPayEmail(user.faucetpay_email)) {
      return jsonResponse({
        ok: false,
        error: "Please register a valid FaucetPay email in Rapid Ads first."
      }, 200);
    }

    if (await hasUnresolvedPayment(db, telegramId)) {
      return jsonResponse({
        ok: false,
        status: "BLOCKED",
        error: "An earlier payment is still being reconciled."
      }, 200);
    }

    if (!CONFIG.PAYOUTS_ENABLED) {
      return jsonResponse({
        ok: false,
        error: "Payouts are temporarily disabled."
      }, 200);
    }

    const now = unixTime();
    const claimDay = utcDateKey();
    const rewardUnits = 20000;
    const currency = "USDT";

    const paymentId = randomId("payment");
    const idempotencyKey = `rapid-ads-daily-bonus-${claimId}`;
    const faucetpayEmail = user.faucetpay_email.trim().toLowerCase();

    // All three database operations run together:
    // 1. Consume the user's valid, unexpired challenge.
    // 2. Create the once-per-UTC-day claim.
    // 3. Create exactly one payment attempt.
    const results = await db.batch([
      db.prepare(`
        UPDATE tbc_daily_challenges
        SET consumed_at = ?
        WHERE id = ?
          AND telegram_id = ?
          AND consumed_at IS NULL
          AND expires_at >= ?
      `).bind(
        now,
        claimId,
        telegramId,
        now
      ),

      db.prepare(`
        INSERT INTO tbc_daily_claims (
          id,
          telegram_id,
          claim_day,
          payment_id,
          faucetpay_email,
          amount_units,
          currency,
          status,
          created_at,
          updated_at
        )
        SELECT ?, ?, ?, ?, ?, ?, ?, 'PROCESSING', ?, ?
        WHERE EXISTS (
          SELECT 1
          FROM tbc_daily_challenges
          WHERE id = ?
            AND telegram_id = ?
            AND consumed_at = ?
        )
        ON CONFLICT(telegram_id, claim_day) DO UPDATE SET
          id = excluded.id,
          payment_id = excluded.payment_id,
          faucetpay_email = excluded.faucetpay_email,
          amount_units = excluded.amount_units,
          currency = excluded.currency,
          status = 'PROCESSING',
          updated_at = excluded.updated_at
        WHERE tbc_daily_claims.status = 'FAILED'
      `).bind(
        claimId,
        telegramId,
        claimDay,
        paymentId,
        faucetpayEmail,
        rewardUnits,
        currency,
        now,
        now,
        claimId,
        telegramId,
        now
      ),

      db.prepare(`
        INSERT INTO payments (
          id,
          telegram_id,
          faucetpay_email,
          amount_units,
          currency,
          status,
          idempotency_key,
          session_id,
          created_at,
          updated_at
        )
        SELECT ?, ?, ?, ?, ?, 'PROCESSING', ?, NULL, ?, ?
        WHERE EXISTS (
          SELECT 1
          FROM tbc_daily_claims
          WHERE id = ?
            AND telegram_id = ?
            AND payment_id = ?
            AND status = 'PROCESSING'
        )
        ON CONFLICT(idempotency_key) DO NOTHING
      `).bind(
        paymentId,
        telegramId,
        faucetpayEmail,
        rewardUnits,
        currency,
        idempotencyKey,
        now,
        now,
        claimId,
        telegramId,
        paymentId
      )
    ]);

    const challengeConsumed =
      Number(results[0]?.meta?.changes || 0) === 1;

    const claimInserted =
      Number(results[1]?.meta?.changes || 0) === 1;

    const paymentInserted =
      Number(results[2]?.meta?.changes || 0) === 1;

    if (!challengeConsumed) {
      return jsonResponse({
        ok: false,
        status: "INVALID_CHALLENGE",
        error: "This challenge is invalid, expired, or has already been used."
      }, 200);
    }

    if (!claimInserted || !paymentInserted) {
      return jsonResponse({
        ok: false,
        status: "ALREADY_CLAIMED",
        error: "Today's Daily Bonus has already been claimed or the payment attempt could not be created."
      }, 200);
    }

    // From this point onward, never create another payout attempt
    // for this claim ID.
    if (!env.FAUCETPAY_API_KEY) {
      await updateDailyBonusPayment(
        db,
        claimId,
        paymentId,
        "FAILED",
        null
      );

      return jsonResponse({
        ok: false,
        status: "FAILED",
        error: "FaucetPay is not configured."
      }, 200);
    }

    let response;

    try {
      response = await fetch(
        `${CONFIG.FAUCETPAY_API_BASE}/send`,
        {
          method: "POST",
          headers: {
            "Authorization": `Bearer ${env.FAUCETPAY_API_KEY}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            idempotency_key: idempotencyKey,
            to: faucetpayEmail,
            amount: rewardUnits,
            currency
          }),
          signal: AbortSignal.timeout(15000)
        }
      );
    } catch (error) {
      console.error("Daily Bonus payout request error:", error);

      await updateDailyBonusPayment(
        db,
        claimId,
        paymentId,
        "UNKNOWN",
        null
      );

      return jsonResponse({
        ok: false,
        status: "UNKNOWN",
        error: "Payment outcome is uncertain. Reconciliation is required."
      }, 200);
    }

    let result = null;

    try {
      result = await response.json();
    } catch {
      // An unreadable response has an uncertain outcome.
    }

    if (
      response.ok &&
      result?.success === true &&
      result.data?.payout_id
    ) {
      const payoutId = String(result.data.payout_id);

      await updateDailyBonusPayment(
        db,
        claimId,
        paymentId,
        "PAID",
        payoutId
      );

      return jsonResponse({
        ok: true,
        status: "PAID",
        amount: "0.0002",
        currency: "USDT",
        payout_id: payoutId
      });
    }

    // Do not retry an unsuccessful or ambiguous response.
    await updateDailyBonusPayment(
      db,
      claimId,
      paymentId,
      "UNKNOWN",
      null
    );

    return jsonResponse({
      ok: false,
      status: "UNKNOWN",
      error: "Payment outcome requires reconciliation."
    }, 200);

  } catch (error) {
    console.error("Daily Bonus claim error:", error);

    return jsonResponse({
      ok: false,
      error: error.message || "Daily Bonus processing failed."
    }, 500);
  }
}

// ============================================================
// DAILY BONUS ELIGIBILITY CHECK
// ============================================================

async function handleDailyBonusStatus(request, env) {
  try {
    const { user } = await authenticateRequest(request, env);
    const db = getDatabase(env);

    await requireChannelAccess(db, env, user.id);

    const registeredUser = await getRegisteredUser(db, user.id);

    if (
      !registeredUser ||
      !validFaucetPayEmail(registeredUser.faucetpay_email)
    ) {
      return jsonResponse({
        ok: true,
        eligible: false,
        reason: "EMAIL_REQUIRED",
        message: "Register your FaucetPay email first."
      });
    }

    const claimDay = utcDateKey();

    const existingClaim = await db.prepare(`
      SELECT id, status, created_at
      FROM tbc_daily_claims
      WHERE telegram_id = ?
        AND claim_day = ?
      LIMIT 1
    `).bind(user.id, claimDay).first();

    if (existingClaim && String(existingClaim.status).toUpperCase() !== "FAILED") {
      return jsonResponse({
        ok: true,
        eligible: false,
        reason: "ALREADY_CLAIMED",
        status: existingClaim.status,
        message: "Today's Daily Bonus has already been claimed."
      });
    }

    const unresolvedPayment = await hasUnresolvedPayment(
      db,
      user.id
    );

    if (unresolvedPayment) {
      return jsonResponse({
        ok: true,
        eligible: false,
        reason: "PAYMENT_PENDING",
        message: "An earlier payment must be reconciled first."
      });
    }

    return jsonResponse({
      ok: true,
      eligible: true,
      amount: "0.0002",
      currency: "USDT",
      claim_day: claimDay,
      message: "You are eligible for today's Daily Bonus."
    });

  } catch (error) {
    console.error("Daily Bonus eligibility error:", error);

    return jsonResponse({
      ok: false,
      eligible: false,
      error: "Unable to check Daily Bonus eligibility."
    }, 400);
  }
}

async function updateDailyBonusPayment(
  db,
  claimId,
  paymentId,
  status,
  payoutId
) {
  const now = unixTime();

  const results = await db.batch([
    db.prepare(`
      UPDATE payments
      SET status = ?,
          faucetpay_reference = ?,
          updated_at = ?
      WHERE id = ?
        AND status = 'PROCESSING'
    `).bind(status, payoutId, now, paymentId),

    db.prepare(`
      UPDATE tbc_daily_claims
      SET status = ?,
          updated_at = ?
      WHERE id = ?
        AND payment_id = ?
        AND status = 'PROCESSING'
    `).bind(status, now, claimId, paymentId)
  ]);

  const paymentUpdated =
    Number(results[0]?.meta?.changes || 0) === 1;

  const claimUpdated =
    Number(results[1]?.meta?.changes || 0) === 1;

  if (!paymentUpdated || !claimUpdated) {
    throw new Error(
      "Daily Bonus payment records could not both be finalized."
    );
  }
}
