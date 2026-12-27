import tls from 'tls';

/**
 * Passive read-only TLS certificate inspection on port 443.
 * Never treats HTTPS alone as proof of website safety.
 */
export function inspectSslCertificate(hostname) {
  return new Promise((resolve) => {
    const start = Date.now();
    let settled = false;

    const finish = (result) => {
      if (settled) return;
      settled = true;
      resolve({ ...result, durationMs: Date.now() - start });
    };

    const socket = tls.connect(
      {
        host: hostname,
        port: 443,
        servername: hostname,
        rejectUnauthorized: false,
        timeout: 5500,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const authorized = socket.authorized;
          const authError = socket.authorizationError;

          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            return finish({
              status: 'unavailable',
              httpsAvailable: false,
              sslStatus: 'No SSL certificate presented on port 443',
              sslIssuer: 'Data unavailable',
              sslSubject: 'Data unavailable',
              sslValidFrom: 'Data unavailable',
              sslValidTo: 'Data unavailable',
              authorized: false,
              protocol: protocol || 'Data unavailable',
              reason: 'TLS handshake completed without peer certificate',
            });
          }

          const validToDate = cert.valid_to ? new Date(cert.valid_to) : null;
          const isExpired = validToDate ? validToDate.getTime() < Date.now() : false;
          const issuer = cert.issuer?.O || cert.issuer?.CN || 'Unknown Issuer';
          const subject = cert.subject?.CN || hostname;

          let sslStatus = 'Valid TLS Certificate';
          if (isExpired) sslStatus = 'Expired SSL Certificate';
          else if (!authorized) sslStatus = `Untrusted / Self-Signed Certificate (${authError || 'unverified chain'})`;

          finish({
            status: 'live',
            httpsAvailable: true,
            sslStatus: `${sslStatus} — Note: HTTPS alone does NOT confirm website legitimacy`,
            sslIssuer: issuer,
            sslSubject: subject,
            sslValidFrom: cert.valid_from || 'Data unavailable',
            sslValidTo: cert.valid_to || 'Data unavailable',
            authorized,
            authorizationError: authError || null,
            isExpired,
            protocol: protocol || 'TLS',
            cipher: cipher?.name || 'Unknown',
            reason: 'Inspected via passive read-only TLS handshake on port 443',
          });
        } catch (err) {
          socket.destroy();
          finish({
            status: 'unavailable',
            httpsAvailable: false,
            sslStatus: 'Data unavailable',
            sslIssuer: 'Data unavailable',
            sslSubject: 'Data unavailable',
            sslValidFrom: 'Data unavailable',
            sslValidTo: 'Data unavailable',
            authorized: false,
            reason: `SSL inspection error: ${err.message}`,
          });
        }
      }
    );

    socket.setTimeout(5500, () => {
      socket.destroy();
      finish({
        status: 'unavailable',
        httpsAvailable: false,
        sslStatus: 'HTTPS connection timed out (port 443 unreachable)',
        sslIssuer: 'Data unavailable',
        sslSubject: 'Data unavailable',
        sslValidFrom: 'Data unavailable',
        sslValidTo: 'Data unavailable',
        authorized: false,
        reason: 'TLS connection to port 443 timed out',
      });
    });

    socket.on('error', (err) => {
      finish({
        status: 'unavailable',
        httpsAvailable: false,
        sslStatus: `HTTPS unavailable (${err.code || err.message})`,
        sslIssuer: 'Data unavailable',
        sslSubject: 'Data unavailable',
        sslValidFrom: 'Data unavailable',
        sslValidTo: 'Data unavailable',
        authorized: false,
        reason: `TLS handshake failed: ${err.message}`,
      });
    });
  });
}
