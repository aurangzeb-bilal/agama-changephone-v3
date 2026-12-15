package org.gluu.agama.change.smschange;

import io.jans.agama.engine.script.LogUtils;
import io.jans.as.common.model.common.User;
import io.jans.as.common.service.common.ConfigurationService;
import io.jans.as.common.service.common.UserService;
import io.jans.as.server.model.common.AbstractToken;
import io.jans.as.server.model.common.AuthorizationGrant;
import io.jans.as.server.model.common.AuthorizationGrantList;
import io.jans.as.server.service.AuthenticationService;
import io.jans.model.SmtpConfiguration;
import io.jans.service.CacheService;
import io.jans.service.MailService;
import io.jans.service.cdi.util.CdiUtil;
import io.jans.util.StringHelper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.gluu.agama.change.smtp.*;
import org.gluu.agama.change.users.UserphoneUpdate;
import org.gluu.agama.change.xerobee.XerobeeClient;

public class PhonenumberUpdate extends UserphoneUpdate {

    private static final String MAIL = "mail";
    private static final String UID = "uid";
    private static final String INUM_ATTR = "inum";
    private static final String USER_STATUS = "jansStatus";
    private static final String LANG = "lang";
    private static final String PHONE_NUMBER = "mobile";
    private static final String PHONE_VERIFIED = "phoneNumberVerified";

    private static final SecureRandom RAND = new SecureRandom();
    private static final int OTP_LENGTH = 6;

    // Limits are per user and kept in the Janssen cache.
    private static final int MAX_PASSWORD_FAILURES = 6;
    private static final int PASSWORD_WINDOW_SECONDS = 1800;
    private static final int MAX_OTP_MESSAGES = 5;
    private static final int OTP_WINDOW_SECONDS = 3600;
    private static final int MAX_NUMBER_CHECKS = 10;
    private static final int NUMBER_WINDOW_SECONDS = 3600;
    // Same key as the change-email flow, so the two flows share one password limit.
    private static final String KEY_PW_FAIL = "emailupd_pwfail_";
    private static final String KEY_OTP_SENT = "phoneupd_otp_";
    private static final String KEY_NUMBER_CHECK = "phoneupd_check_";
    private static final Object COUNTER_LOCK = new Object();

    private static final String TOKEN_ERROR = "Access token is invalid or expired";
    private static final String UNAVAILABLE = "Phone update is not available right now";
    private static final String TOO_MANY_ATTEMPTS = "Too many attempts. Try again later.";
    private static final String PHONE_IN_USE = "This phone is already used by another account. Please enter a different one.";
    private static final String CODE_SENT = "An OTP code has been send to your register mobile number.";
    private static final String CODE_NOT_SENT = "A new code could not be sent. Use the last code you received.";
    private static final String FIRST_CODE_NOT_SENT = "The verification code could not be sent. Please try again.";
    private static final String CODE_INVALID = "Invalid code provided.";

    private static final String TWILIO_API = "https://api.twilio.com/2010-04-01/Accounts/";
    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private static PhonenumberUpdate INSTANCE = null;

    private Map<String, String> flowConfig;

    public PhonenumberUpdate() {
    }

    public static synchronized PhonenumberUpdate getInstance(Map<String, String> config) {
        if (INSTANCE == null) {
            INSTANCE = new PhonenumberUpdate();
        }
        INSTANCE.flowConfig = config;
        return INSTANCE;
    }

    // Returns the user the access token belongs to. The uid sent by the app is
    // optional and must match that user.
    public Map<String, Object> resolveTokenOwner(String accessToken, String uidHint) {
        Map<String, Object> result = new HashMap<>();
        result.put("valid", false);
        result.put("errorMessage", TOKEN_ERROR);

        try {
            if (accessToken == null || accessToken.trim().isEmpty()) {
                LogUtils.log("Phone update refused: no access token");
                result.put("errorMessage", "Access token is missing");
                return result;
            }
            String token = accessToken.trim();

            AuthorizationGrantList grantList = CdiUtil.bean(AuthorizationGrantList.class);
            AuthorizationGrant grant = grantList.getAuthorizationGrantByAccessToken(token);
            if (grant == null) {
                LogUtils.log("Phone update refused: token not found");
                return result;
            }

            AbstractToken tokenObject = grant.getAccessToken(token);
            if (tokenObject == null || !tokenObject.isValid()) {
                LogUtils.log("Phone update refused: token expired or revoked");
                return result;
            }

            // Client credential tokens have no user.
            User tokenUser = grant.getUser();
            if (tokenUser == null || StringHelper.isEmpty(tokenUser.getUserId())) {
                LogUtils.log("Phone update refused: token has no user");
                return result;
            }

            User user = getUser(UID, tokenUser.getUserId());
            if (user == null) {
                LogUtils.log("Phone update refused: user % not found", tokenUser.getUserId());
                return result;
            }
            String uid = user.getUserId();

            String status = getSingleValuedAttr(user, USER_STATUS);
            if (status != null && !"active".equalsIgnoreCase(status)) {
                LogUtils.log("Phone update refused: user % is not active", uid);
                return result;
            }

            String hint = uidHint == null ? "" : uidHint.trim();
            if (hint.equals("undefined") || hint.equals("null")) {
                hint = "";
            }
            if (!hint.isEmpty() && !hint.equalsIgnoreCase(uid)) {
                String safeHint = hint.replaceAll("[^A-Za-z0-9._@-]", "?");
                if (safeHint.length() > 64) {
                    safeHint = safeHint.substring(0, 64);
                }
                LogUtils.log("Phone update refused: user % asked for account %", uid, safeHint);
                return result;
            }

            result.put("valid", true);
            result.put("errorMessage", "");
            result.put(INUM_ATTR, getSingleValuedAttr(user, INUM_ATTR));
            result.put(UID, uid);
            result.put(LANG, getSingleValuedAttr(user, LANG));
        } catch (Exception e) {
            LogUtils.log("Phone update refused: token check failed: %", e.getMessage());
            result.put("valid", false);
            result.put("errorMessage", TOKEN_ERROR);
        }

        return result;
    }

    // Checks the current password. Failures are counted per user.
    public Map<String, Object> verifyPassword(String inum, String password) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);
        result.put("fatal", false);
        result.put("errorMessage", UNAVAILABLE);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null) {
                result.put("fatal", true);
                return result;
            }
            String uid = user.getUserId();

            if (password == null || password.isEmpty()) {
                result.put("errorMessage", "Password is required");
                return result;
            }

            // Count the attempt first so parallel requests cannot pass the limit.
            int attempt = takeAttempt(KEY_PW_FAIL, inum, MAX_PASSWORD_FAILURES, PASSWORD_WINDOW_SECONDS);
            if (attempt < 0) {
                LogUtils.log("Phone update locked for user %", uid);
                result.put("fatal", true);
                result.put("errorMessage", TOO_MANY_ATTEMPTS);
                return result;
            }

            AuthenticationService authenticationService = CdiUtil.bean(AuthenticationService.class);
            if (!authenticationService.authenticate(uid, password)) {
                LogUtils.log("Phone update: wrong password for user % (attempt %)", uid, attempt);
                result.put("errorMessage", "Incorrect password");
                if (attempt >= MAX_PASSWORD_FAILURES) {
                    result.put("fatal", true);
                    result.put("errorMessage", TOO_MANY_ATTEMPTS);
                }
                return result;
            }
            clearCounter(KEY_PW_FAIL, inum);

            result.put("ok", true);
            result.put("errorMessage", "");
        } catch (Exception e) {
            LogUtils.log("Phone update: password check failed: %", e.getMessage());
            result.put("ok", false);
            result.put("fatal", true);
            result.put("errorMessage", UNAVAILABLE);
        }

        return result;
    }

    // Checks the new number and sends the first code to it. The flow calls this
    // only after verifyPassword passed.
    public Map<String, Object> startPhoneVerification(String inum, String newPhone, String verificationMethod) {
        Map<String, Object> result = checkNewPhone(inum, newPhone);
        result.put("error", "ExceededTheNumberOfAttemptsAllowed");
        if (!Boolean.TRUE.equals(result.get("ok"))) {
            return result;
        }

        Map<String, Object> otp = issuePhoneOtp(inum, (String) result.get("phone"), verificationMethod);
        if (!Boolean.TRUE.equals(otp.get("sent"))) {
            result.put("ok", false);
            if (Boolean.TRUE.equals(otp.get("limited"))) {
                result.put("fatal", true);
                result.put("error", "ExceededResendAttempts");
                result.put("errorMessage", TOO_MANY_ATTEMPTS);
            } else {
                result.put("errorMessage", FIRST_CODE_NOT_SENT);
            }
            return result;
        }

        result.put("code", otp.get("code"));
        return result;
    }

    private Map<String, Object> checkNewPhone(String inum, String newPhone) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);
        result.put("fatal", false);
        result.put("errorMessage", UNAVAILABLE);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null) {
                result.put("fatal", true);
                return result;
            }
            String uid = user.getUserId();

            String phone = normalizePhone(newPhone);
            if (phone == null) {
                result.put("errorMessage", "Enter a valid phone number");
                return result;
            }

            // Limits how many numbers one user can test per hour.
            if (takeAttempt(KEY_NUMBER_CHECK, inum, MAX_NUMBER_CHECKS, NUMBER_WINDOW_SECONDS) < 0) {
                LogUtils.log("Phone update: number check limit reached for user %", uid);
                result.put("fatal", true);
                result.put("errorMessage", TOO_MANY_ATTEMPTS);
                return result;
            }

            String currentPhone = normalizePhone(getSingleValuedAttr(user, PHONE_NUMBER));
            String verified = getSingleValuedAttr(user, PHONE_VERIFIED);
            if (phone.equals(currentPhone) && "true".equalsIgnoreCase(verified)) {
                result.put("errorMessage", "This is already your phone number");
                return result;
            }

            if (!isPhoneAvailable(uid, phone)) {
                LogUtils.log("Phone update: number already in use (user %)", uid);
                result.put("errorMessage", PHONE_IN_USE);
                return result;
            }

            if (!phoneAccepted(phone, uid)) {
                result.put("errorMessage", "This phone number is not accepted");
                return result;
            }

            result.put("ok", true);
            result.put("errorMessage", "");
            result.put("phone", phone);
        } catch (Exception e) {
            LogUtils.log("Phone update: new number check failed: %", e.getMessage());
            result.put("ok", false);
            result.put("fatal", true);
            result.put("errorMessage", UNAVAILABLE);
        }

        return result;
    }

    // Sends a code by SMS or WhatsApp. The number of messages is limited per user.
    public Map<String, Object> issuePhoneOtp(String inum, String phone, String verificationMethod) {
        Map<String, Object> result = new HashMap<>();
        result.put("sent", false);
        result.put("limited", false);
        result.put("error", "VerificationCodeNotSent");
        result.put("message", CODE_NOT_SENT);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null || StringHelper.isEmpty(phone)) {
                return result;
            }

            if (takeAttempt(KEY_OTP_SENT, inum, MAX_OTP_MESSAGES, OTP_WINDOW_SECONDS) < 0) {
                LogUtils.log("Phone update: code message limit reached for user %", user.getUserId());
                result.put("limited", true);
                result.put("error", "ExceededResendAttempts");
                return result;
            }

            String lang = normalizeLang(getSingleValuedAttr(user, LANG));
            String code = generateCode();

            boolean whatsApp = "whatsapp".equalsIgnoreCase(verificationMethod);
            boolean sent = whatsApp ? sendWhatsApp(phone, code, lang) : sendSms(phone, smsText(code, lang));
            if (!sent) {
                LogUtils.log("Phone update: code could not be sent to % for user %", maskPhone(phone), user.getUserId());
                return result;
            }

            LogUtils.log("Phone update: code sent to % for user %", maskPhone(phone), user.getUserId());
            result.put("sent", true);
            result.put("code", code);
            result.put("error", "");
            result.put("message", CODE_SENT);
        } catch (Exception e) {
            LogUtils.log("Phone update: could not send code: %", e.getMessage());
            result.put("sent", false);
        }

        return result;
    }

    // Compares the submitted code with the one that was sent.
    public Map<String, Object> checkOtp(String expected, String provided) {
        Map<String, Object> result = new HashMap<>();
        boolean ok = codesMatch(expected, provided);
        result.put("ok", ok);
        result.put("errorMessage", ok ? "" : CODE_INVALID);
        return result;
    }

    // A missing code on either side never matches.
    private boolean codesMatch(String expected, String provided) {
        if (expected == null || provided == null) {
            return false;
        }
        String given = provided.trim();
        if (expected.length() != OTP_LENGTH || given.length() != OTP_LENGTH) {
            return false;
        }
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8), given.getBytes(StandardCharsets.UTF_8));
    }

    // Writes the new number and marks it verified. Nothing else is changed.
    public Map<String, Object> applyPhoneChange(String inum, String phone) {
        Map<String, Object> result = new HashMap<>();
        result.put("ok", false);

        try {
            User user = getUser(INUM_ATTR, inum);
            if (user == null || StringHelper.isEmpty(phone)) {
                return result;
            }
            if (!isPhoneAvailable(user.getUserId(), phone)) {
                LogUtils.log("Phone update: number already in use (user %)", user.getUserId());
                return result;
            }

            String email = getSingleValuedAttr(user, MAIL);
            String lang = getSingleValuedAttr(user, LANG);

            user.setAttribute(PHONE_NUMBER, phone);
            user.setAttribute(PHONE_VERIFIED, Boolean.TRUE);

            UserService userService = CdiUtil.bean(UserService.class);
            user = userService.updateUser(user);
            if (user == null) {
                return result;
            }

            LogUtils.log("Phone updated for user %", inum);
            result.put("ok", true);
            result.put("email", email == null ? "" : email);
            result.put(LANG, lang == null ? "" : lang);
        } catch (Exception e) {
            LogUtils.log("Phone update: saving failed: %", e.getMessage());
            result.put("ok", false);
        }

        return result;
    }

    // Tells the account's email address that the phone number was changed.
    public String notifyPhoneChanged(String email, String lang) {
        if (email == null || email.trim().isEmpty()) {
            return null;
        }

        Map<String, String> template;
        switch (normalizeLang(lang)) {
            case "ar":
                template = PhoneUpdateNoticeAr.get();
                break;
            case "es":
                template = PhoneUpdateNoticeEs.get();
                break;
            case "fr":
                template = PhoneUpdateNoticeFr.get();
                break;
            case "id":
                template = PhoneUpdateNoticeId.get();
                break;
            case "pt":
                template = PhoneUpdateNoticePt.get();
                break;
            default:
                template = PhoneUpdateNoticeEn.get();
                break;
        }
        return sendMail(email.trim(), template) ? "SUCCESS" : null;
    }

    // Asks the backend to pull the user's new data from Janssen.
    public String syncBackend(String inum) {
        try {
            String publicKey = flowConfig == null ? null : flowConfig.get("PUBLIC_KEY");
            String privateKey = flowConfig == null ? null : flowConfig.get("PRIVATE_KEY");
            if (StringHelper.isEmpty(publicKey) || StringHelper.isEmpty(privateKey)) {
                LogUtils.log("Phone update: backend sync skipped, keys are not configured");
                return null;
            }

            String apiBaseUrl = flowConfig.get("API_BASE_URL");
            if (StringHelper.isEmpty(apiBaseUrl)) {
                apiBaseUrl = "https://api.phiwallet.com";
            }

            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(privateKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] hashBytes = mac.doFinal(inum.getBytes(StandardCharsets.UTF_8));
            StringBuilder signature = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    signature.append('0');
                }
                signature.append(hex);
            }

            String url = apiBaseUrl.replaceAll("/+\\z", "") + "/v1/webhooks/users/" + inum + "/sync";
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("X-AUTH-CLIENT", publicKey)
                    .header("X-HMAC-SIGNATURE", signature.toString())
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build();
            HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                LogUtils.log("Phone update: backend sync returned HTTP % for user %", response.statusCode(), inum);
                return null;
            }
            return "SUCCESS";
        } catch (Exception e) {
            LogUtils.log("Phone update: backend sync failed for user %: %", inum, e.getMessage());
            return null;
        }
    }

    // Screens the number with Xerobee. Skipped when Xerobee is not configured.
    private boolean phoneAccepted(String phone, String uid) {
        if (flowConfig == null || StringHelper.isEmpty(flowConfig.get("XEROBEE_URL"))) {
            return true;
        }

        Map<String, Object> verdict = XerobeeClient.check(flowConfig, null, phone, "change_phone", XerobeeClient.clientIp());
        if (verdict.get("error") != null) {
            LogUtils.log("Phone update: Xerobee check failed for user %: %", uid, verdict.get("error"));
        }
        if (Boolean.TRUE.equals(verdict.get("wouldBlock"))) {
            LogUtils.log("Phone update: Xerobee would block the number for user %", uid);
        }

        boolean allowed = Boolean.TRUE.equals(verdict.get("allowed"));
        if (!allowed) {
            LogUtils.log("Phone update: number refused for user % (%)", uid, verdict.get("phoneReason"));
        }
        return allowed;
    }

    // A number is taken when another active account has it. Accounts with no
    // status count as active.
    private boolean isPhoneAvailable(String uid, String phone) {
        UserService userService = CdiUtil.bean(UserService.class);
        // Older records may hold the number without the leading plus.
        List<String> forms = java.util.Arrays.asList(phone, phone.substring(1));

        for (String form : forms) {
            List<User> users = userService.getUsersByAttribute(PHONE_NUMBER, form, true, 10);
            if (users == null) {
                continue;
            }
            for (User other : users) {
                if (other.getUserId().equalsIgnoreCase(uid)) {
                    continue;
                }
                User fullUser = userService.getUser(other.getUserId(), UID, USER_STATUS);
                String status = fullUser == null ? null : getSingleValuedAttr(fullUser, USER_STATUS);
                if (status == null || "active".equalsIgnoreCase(status)) {
                    return false;
                }
            }
        }
        return true;
    }

    // Returns the number as + followed by 8 to 15 digits, or null if it is not valid.
    private String normalizePhone(String phone) {
        if (phone == null) {
            return null;
        }
        String cleaned = phone.trim().replaceAll("[\\s().-]", "");
        if (cleaned.startsWith("00")) {
            cleaned = "+" + cleaned.substring(2);
        }
        if (!cleaned.startsWith("+")) {
            cleaned = "+" + cleaned;
        }
        String e164 = '''^[+][1-9][0-9]{7,14}$''';
        return Pattern.compile(e164).matcher(cleaned).matches() ? cleaned : null;
    }

    private String maskPhone(String phone) {
        if (phone == null || phone.length() < 7) {
            return "***";
        }
        return phone.substring(0, 4) + "***" + phone.substring(phone.length() - 2);
    }

    private String generateCode() {
        StringBuilder code = new StringBuilder();
        for (int i = 0; i < OTP_LENGTH; i++) {
            code.append(RAND.nextInt(10));
        }
        return code.toString();
    }

    private String smsText(String code, String lang) {
        switch (lang) {
            case "ar":
                return "رمز التحقق OTP الخاص بك من Phi Wallet هو " + code + ". لا تشاركه مع أي شخص.";
            case "es":
                return "Tu código de Phi Wallet es " + code + ". No lo compartas con nadie.";
            case "fr":
                return "Votre code Phi Wallet est " + code + ". Ne le partagez avec personne.";
            case "id":
                return "Kode Phi Wallet Anda adalah " + code + ". Jangan bagikan kepada siapa pun.";
            case "pt":
                return "O seu código da Phi Wallet é " + code + ". Não o partilhe com ninguém.";
            default:
                return "Your Phi Wallet OTP is " + code + ". Do not share it with anyone.";
        }
    }

    private boolean sendSms(String phone, String message) throws Exception {
        String fromNumber = getFromNumberForPhone(phone);
        if (StringHelper.isEmpty(fromNumber)) {
            LogUtils.log("Phone update: FROM_NUMBER is not configured");
            return false;
        }
        String formBody = "To=" + encode(phone) + "&From=" + encode(fromNumber) + "&Body=" + encode(message);
        return postToTwilio(formBody);
    }

    // WhatsApp uses one sender and an approved template per language.
    private boolean sendWhatsApp(String phone, String code, String lang) throws Exception {
        String fromNumber = flowConfig.get("FROM_NUMBER_WHATSAPP");
        if (StringHelper.isEmpty(fromNumber)) {
            LogUtils.log("Phone update: FROM_NUMBER_WHATSAPP is not configured");
            return false;
        }

        String contentSid = flowConfig.get("WHATSAPP_CONTENT_SID_" + lang.toUpperCase());
        if (StringHelper.isEmpty(contentSid)) {
            contentSid = flowConfig.get("WHATSAPP_CONTENT_SID_EN");
        }
        if (StringHelper.isEmpty(contentSid)) {
            LogUtils.log("Phone update: no WhatsApp template is configured");
            return false;
        }

        String variables = "{\"1\":\"" + code + "\"}";
        String formBody = "To=" + encode("whatsapp:" + phone) + "&From=" + encode("whatsapp:" + fromNumber) + "&ContentSid=" + encode(contentSid) + "&ContentVariables=" + encode(variables);
        return postToTwilio(formBody);
    }

    private boolean postToTwilio(String formBody) throws Exception {
        String accountSid = flowConfig.get("ACCOUNT_SID");
        String authToken = flowConfig.get("AUTH_TOKEN");
        if (StringHelper.isEmpty(accountSid) || StringHelper.isEmpty(authToken)) {
            LogUtils.log("Phone update: Twilio credentials are not configured");
            return false;
        }
        String credentials = Base64.getEncoder().encodeToString((accountSid + ":" + authToken).getBytes(StandardCharsets.UTF_8));

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(TWILIO_API + accountSid + "/Messages.json"))
                .timeout(Duration.ofSeconds(10))
                .header("Authorization", "Basic " + credentials)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(formBody))
                .build();
        HttpResponse<String> response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            LogUtils.log("Phone update: Twilio returned HTTP %", response.statusCode());
            return false;
        }
        return true;
    }

    private String encode(String value) throws Exception {
        return URLEncoder.encode(value, "UTF-8");
    }

    // Sender by destination: US_COUNTRY_CODES use FROM_NUMBER_US,
    // RESTRICTED_COUNTRY_CODES use FROM_NUMBER_RESTRICTED_COUNTRIES, the rest use FROM_NUMBER.
    private String getFromNumberForPhone(String phone) {
        String defaultFromNumber = flowConfig.get("FROM_NUMBER");
        Set<String> usCodes = parseCodes(flowConfig.get("US_COUNTRY_CODES"));
        Set<String> restrictedCodes = parseCodes(flowConfig.get("RESTRICTED_COUNTRY_CODES"));

        Set<String> knownCodes = new HashSet<>();
        knownCodes.addAll(usCodes);
        knownCodes.addAll(restrictedCodes);

        String countryCode = extractCountryCode(phone, knownCodes);
        if (countryCode == null) {
            return defaultFromNumber;
        }

        String usFromNumber = flowConfig.get("FROM_NUMBER_US");
        if (usCodes.contains(countryCode) && !StringHelper.isEmpty(usFromNumber)) {
            return usFromNumber;
        }

        String restrictedFromNumber = flowConfig.get("FROM_NUMBER_RESTRICTED_COUNTRIES");
        if (restrictedCodes.contains(countryCode) && !StringHelper.isEmpty(restrictedFromNumber)) {
            return restrictedFromNumber;
        }

        return defaultFromNumber;
    }

    private Set<String> parseCodes(String commaSeparated) {
        Set<String> codes = new HashSet<>();
        if (commaSeparated == null) {
            return codes;
        }
        for (String part : commaSeparated.split(",")) {
            String code = part.trim();
            if (!code.isEmpty()) {
                codes.add(code);
            }
        }
        return codes;
    }

    // "1" for US and Canada, a configured 3-digit code when it matches, otherwise the first 2 digits.
    private String extractCountryCode(String phone, Set<String> knownCodes) {
        String digits = phone.startsWith("+") ? phone.substring(1) : phone;
        if (digits.length() < 3) {
            return null;
        }
        if (digits.startsWith("1")) {
            return "1";
        }
        String threeDigit = digits.substring(0, 3);
        if (knownCodes.contains(threeDigit)) {
            return threeDigit;
        }
        return digits.substring(0, 2);
    }

    private boolean sendMail(String to, Map<String, String> template) {
        try {
            ConfigurationService configService = CdiUtil.bean(ConfigurationService.class);
            SmtpConfiguration smtpConfig = configService.getConfiguration().getSmtpConfiguration();
            if (smtpConfig == null) {
                LogUtils.log("SMTP configuration is missing.");
                return false;
            }

            String subject = template.get("subject");
            String htmlBody = template.get("body");
            String textBody = htmlBody.replaceAll("\\<.*?\\>", "");

            MailService mailService = CdiUtil.bean(MailService.class);
            boolean sent = mailService.sendMailSigned(
                    smtpConfig.getFromEmailAddress(),
                    smtpConfig.getFromName(),
                    to,
                    null,
                    subject,
                    textBody,
                    htmlBody);

            if (!sent) {
                LogUtils.log("Phone update: notice email could not be sent");
            }
            return sent;
        } catch (Exception e) {
            LogUtils.log("Phone update: notice email failed: %", e.getMessage());
            return false;
        }
    }

    private String normalizeLang(String lang) {
        return (lang != null && !lang.isEmpty()) ? lang.toLowerCase() : "en";
    }

    // Returns the attempt number, or -1 when the limit is used up.
    private int takeAttempt(String prefix, String inum, int limit, int windowSeconds) {
        synchronized (COUNTER_LOCK) {
            CacheService cacheService = CdiUtil.bean(CacheService.class);
            Object value = cacheService.get(prefix + inum);
            int used = value == null ? 0 : Integer.parseInt(value.toString());
            if (used >= limit) {
                return -1;
            }
            cacheService.put(windowSeconds, prefix + inum, String.valueOf(used + 1));
            return used + 1;
        }
    }

    private void clearCounter(String prefix, String inum) {
        CacheService cacheService = CdiUtil.bean(CacheService.class);
        cacheService.remove(prefix + inum);
    }

    private String getSingleValuedAttr(User user, String attribute) {
        Object value = null;
        if (attribute.equals(UID)) {
            value = user.getUserId();
        } else if (attribute.equals(USER_STATUS)) {
            value = user.getStatus() != null ? user.getStatus().getValue() : null;
        } else {
            value = user.getAttribute(attribute, true, false);
        }
        return value == null ? null : value.toString();
    }

    private User getUser(String attributeName, String value) {
        UserService userService = CdiUtil.bean(UserService.class);
        return userService.getUserByAttribute(attributeName, value, true);
    }
}
