import com.microsoft.azure.imds.samples.IMDSSample;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

public class AttestationTest
{
    public static void main(String[] args) throws Exception
    {
        Method generateNonce = IMDSSample.class.getDeclaredMethod("GenerateNonce");
        generateNonce.setAccessible(true);
        Set<String> nonces = new HashSet<String>();
        for(int i = 0; i < 100; i++)
        {
            String nonce = (String)generateNonce.invoke(null);
            if(!nonce.matches("[0-9]{10}") || !nonces.add(nonce))
            {
                throw new AssertionError("Invalid or repeated nonce");
            }
        }

        Method validate = IMDSSample.class.getDeclaredMethod("ValidateAttestedPayload", String.class, String.class);
        validate.setAccessible(true);
        DateTimeFormatter format = DateTimeFormatter.ofPattern("MM/dd/uu HH:mm:ss xx", Locale.ROOT);
        String future = OffsetDateTime.now(ZoneOffset.UTC).plusMinutes(5).format(format);
        String now = OffsetDateTime.now(ZoneOffset.UTC).format(format);
        String nonce = "0123456789";
        validate.invoke(null, payload(nonce, future), nonce);
        String[] invalid = {
            payload("prefix" + nonce, future),
            "{\"nonce\":\"wrong\",\"other\":\"" + nonce + "\"}",
            "{\"nonce\":\"" + nonce + "\"}",
            payload(nonce, "not a timestamp"),
            payload(nonce, "02/30/30 00:00:00 -0000"),
            payload(nonce, "01/01/30 00:00:00 +9999"),
            payload(nonce, "01/01/20 00:00:00 -0000"),
            payload(nonce, now)
        };
        for(String content : invalid)
        {
            try
            {
                validate.invoke(null, content, nonce);
                throw new AssertionError("Accepted an invalid payload: " + content);
            }
            catch(InvocationTargetException expected)
            {
                if(!(expected.getCause() instanceof RuntimeException))
                {
                    throw expected;
                }
            }
        }
        System.out.println("Java attestation payload checks passed.");
    }

    private static String payload(String nonce, String expiry)
    {
        return "{\"nonce\":\"" + nonce + "\",\"timeStamp\":{\"expiresOn\":\"" + expiry + "\"}}";
    }
}
