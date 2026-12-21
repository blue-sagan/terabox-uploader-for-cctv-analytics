import { createEvidenceServer } from './server.js';
import { TeraBoxCookieArchive } from './terabox-cookie.js';

const required = ['GOOGLE_OAUTH_CLIENT_ID', 'TERABOX_NDUS', 'PORT'];
for (const name of required) {
  if (!process.env[name]) {
    process.stderr.write('Missing required configuration: ' + name + '\n');
    process.exit(1);
  }
}
const port = Number(process.env.PORT);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  process.stderr.write('PORT must be an integer between 1 and 65535\n');
  process.exit(1);
}
const archive = new TeraBoxCookieArchive({ ndus: process.env.TERABOX_NDUS });
const verifyIdentity = async jwt => {
  const { verifyGoogleIdentityToken } = await import('./google-identity.js');
  return verifyGoogleIdentityToken(jwt, process.env.GOOGLE_OAUTH_CLIENT_ID);
};
const server = createEvidenceServer({
  verifyIdentity,
  archiveAdapter: {
    put: async input => {
      const result = await archive.putEvidence(input);
      return 'terabox-fsid:' + result.fsId;
    },
  },
});
server.listen(port, '0.0.0.0', () => {
  process.stdout.write('Melyqra cloned TeraBox evidence gateway listening on port ' + port + '\n');
});
