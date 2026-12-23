package demo;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

public class Modern {
    void modern() throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.3");
        SSLParameters params = new SSLParameters();
        params.setProtocols(new String[] {"TLSv1.3"});
        params.setCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"});
        params.setNamedGroups(new String[] {"X25519MLKEM768"});
    }
}
