import { createEvidenceServer } from './server.js';

const required = ['GOOGLE_OAUTH_CLIENT_ID', 'PORT'];
for (const name of required) {
  if (!process.env[name]) {
    process.stderr.write(`Missing required configuration: ${name}\n`);
    process.exit(1);
  }
}

// Fail closed until an independently verified TeraBox adapter is configured.
// Never accept a TeraBox NDUS cookie from an HTTP request or customer identity.
const verifyIdentity = async (jwt) => {
  const { verifyGoogleIdentityToken } = await import('./google-identity.js');
  return verifyGoogleIdentityToken(jwt, process.env.GOOGLE_OAUTH_CLIENT_ID);
};

const server = createEvidenceServer({ verifyIdentity, archiveAdapter: null });
server.listen(Number(process.env.PORT), '127.0.0.1', () => {
  process.stdout.write(`Melyqra evidence gateway listening on 127.0.0.1:${process.env.PORT}\n`);
});
