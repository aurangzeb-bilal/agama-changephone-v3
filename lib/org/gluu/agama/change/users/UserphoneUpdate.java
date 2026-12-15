package org.gluu.agama.change.users;

import java.util.Map;
import org.gluu.agama.change.smschange.PhonenumberUpdate;

public abstract class UserphoneUpdate {

    public abstract Map<String, Object> resolveTokenOwner(String accessToken, String uidHint);

    public abstract Map<String, Object> verifyPassword(String inum, String password);

    public abstract Map<String, Object> startPhoneVerification(String inum, String newPhone, String verificationMethod);

    public abstract Map<String, Object> issuePhoneOtp(String inum, String phone, String verificationMethod);

    public abstract Map<String, Object> checkOtp(String expected, String provided);

    public abstract Map<String, Object> applyPhoneChange(String inum, String phone);

    public abstract String notifyPhoneChanged(String email, String lang);

    public abstract String syncBackend(String inum);

    public static UserphoneUpdate getInstance(Map<String, String> config) {
        return PhonenumberUpdate.getInstance(config);
    }
}
