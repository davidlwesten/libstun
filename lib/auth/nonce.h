#pragma once

#include <byo/stun/stun.h>

/// The size of RFC 8489's nonce cookie: "obMatJos2" and the base64 of the
/// 24 security feature bits
static constexpr size_t STUN_AUTH_NONCE_COOKIE_SIZE = 13;

/// The size of a nonce stun_auth_nonce_make writes, in characters, no
/// terminator
static constexpr size_t STUN_AUTH_NONCE_SIZE = STUN_AUTH_NONCE_COOKIE_SIZE + 72;

/// The security feature bit for password algorithms, bit 0 counted from
/// the most significant end of the 24
static constexpr uint32_t STUN_AUTH_FEATURE_PASSWORD_ALGORITHMS = 1u << 23;

/// The security feature bit for username anonymity, bit 1
static constexpr uint32_t STUN_AUTH_FEATURE_USERNAME_ANONYMITY = 1u << 22;

/**
 * @brief Make a nonce that stun_auth_nonce_check accepts for `secret` and
 *        `algorithms` until `expiry`, with nothing kept in between
 *
 * The nonce is the cookie, its password algorithms bit set when
 * `algorithms` isn't empty, then the expiry, an 8-byte salt drawn from
 * `rng` so no two are the same, and HMAC-SHA1(secret, cookie, expiry,
 * salt and `algorithms`), those three in lowercase hex. The expiry is 8
 * bytes, big-endian, so its 16 characters and the salt's 16 stand ahead
 * of the HMAC's 40, and a check that fails the HMAC never trusts the
 * expiry it reads.
 *
 * @param[in]  secret     The secret the server keeps for its nonces, not
 *                        empty
 * @param[in]  algorithms The PASSWORD-ALGORITHMS value the nonce goes out
 *                        with, empty for none
 * @param[in]  expiry     When the nonce stops being valid
 * @param[in]  rng        The agent's RNG, for the salt
 * @param[out] out        At least STUN_AUTH_NONCE_SIZE bytes to write into
 *
 * @returns STUN_RESULT_OK, or
 *          - STUN_RESULT_NO_SPACE: `out` is smaller than
 *            STUN_AUTH_NONCE_SIZE
 *          - STUN_RESULT_CALLBACK: the RNG failed
 */
stun_result_t stun_auth_nonce_make(stun_const_view_t secret,
                                   stun_const_view_t algorithms,
                                   stun_time_ms_t expiry,
                                   stun_rng_t rng,
                                   stun_view_t out);

/**
 * @brief Whether `nonce` is one stun_auth_nonce_make made for `secret`
 *        and `algorithms`, and still in date at `now`
 *
 * Checks the length, the cookie, that every character after it is
 * lowercase hex, that the HMAC matches, taking as long wherever it differs, and
 * only then the expiry. A nonce is in date while `now` hasn't reached the
 * expiry, and while the expiry lies no more than `lifetime` ahead. The far edge
 * is there because an expiry is absolute on a clock whose origin may reset:
 * after a restart under the same secret, a check without one would let
 * old nonces live out the rest of a lifetime counted from the old
 * uptime, so one further ahead than a whole `lifetime` is refused as
 * belonging to a reading this check can't place.
 *
 * @param[in] secret     The secret the server keeps for its nonces
 * @param[in] algorithms The PASSWORD-ALGORITHMS value the server sends,
 *                       empty for none
 * @param[in] nonce      The nonce as it came
 * @param[in] lifetime   How long a nonce lives, the same its make worked to
 * @param[in] now        The current time, the agent's clock, as everywhere
 *
 * @returns Whether the nonce came from this secret and these algorithms,
 *          and is in date
 */
bool stun_auth_nonce_check(stun_const_view_t secret,
                           stun_const_view_t algorithms,
                           stun_const_view_t nonce,
                           stun_duration_ms_t lifetime,
                           stun_time_ms_t now);

/**
 * @brief The security feature bits of the cookie `nonce` starts with, any
 *        server's
 *
 * @returns The 24 bits, STUN_AUTH_FEATURE_* among them; 0 for a nonce
 *          without a cookie
 */
uint32_t stun_auth_nonce_features(stun_const_view_t nonce);
