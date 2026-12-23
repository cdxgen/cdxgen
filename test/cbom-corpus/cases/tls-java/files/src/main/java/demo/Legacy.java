package demo;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

public class Legacy {
    static final String OLD = "TLSv1";

    void legacy(SSLSocket socket) throws Exception {
        SSLContext context = SSLContext.getInstance("TLSv1.1");
        SSLParameters params = new SSLParameters();
        params.setProtocols(new String[] {OLD, "TLSv1.2"});
        params.setCipherSuites(new String[] {"TLS_RSA_WITH_3DES_EDE_CBC_SHA"});
        params.setNamedGroups(new String[] {"X25519MLKEM768", "x25519", "secp256r1"});
        socket.setEnabledProtocols(new String[] {"TLSv1.1"});
    }
}
