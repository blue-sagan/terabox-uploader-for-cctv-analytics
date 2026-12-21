import { createEvidenceServer } from './server.js';
import { EncryptedTokenStore } from './encrypted-token-store.js';
import { TeraBoxOpenPlatform } from './terabox-openapi.js';

const required = ['GOOGLE_OAUTH_CLIENT_ID', 'PORT'];
for (const name of required) {
  if (!process.env[name]) {
    process.stderr.write(`Missing required configuration: ${name}\n`);
    process.exit(1);
  }
}
const port = Number(process.env.PORT);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  process.stderr.write('PORT must be an integer between 1 and 65535\n');
  process.exit(1);
}

const teraboxNames = [
  'TERABOX_CLIENT_ID',
  'TERABOX_CLIENT_SECRET',
  'TERABOX_PRIVATE_SECRET',
  'TERABOX_TOKEN_ENCRYPTION_KEY',
  'TERABOX_TOKEN_STORE_PATH',
  'TERABOX_APP_ROOT',
  'OWNER_ADMIN_TOKEN',
];
const configured = teraboxNames.filter(name => Boolean(process.env[name]));
let teraboxClient = null;
let archiveAdapter = null;

if (configured.length > 0 && configured.length !== teraboxNames.length) {
  process.stderr.write('TeraBox setup is partial. Configure all TeraBox secrets and paths together, or leave all TeraBox settings unset.\n');
  process.exit(1);
}

if (configured.length === teraboxNames.length) {
  const tokenStore = new EncryptedTokenStore({
    filePath: process.env.TERABOX_TOKEN_STORE_PATH,
    encryptionKey: process.env.TERABOX_TOKEN_ENCRYPTION_KEY,
  });
  teraboxClient = new TeraBoxOpenPlatform({
    clientId: process.env.TERABOX_CLIENT_ID,
    clientSecret: process.env.TERABOX_CLIENT_SECRET,
    privateSecret: process.env.TERABOX_PRIVATE_SECRET,
    tokenStore,
    appRoot: process.env.TERABOX_APP_ROOT,
  });
  archiveAdapter = {
    put: async ({ identity, objectName, content }) => {
      const result = await teraboxClient.putEvidence({ identity, objectName, content });
      return `terabox-fsid:${result.fsId}`;
    },
  };
}

const verifyIdentity = async jwt => {
  const { verifyGoogleIdentityToken } = await import('./google-identity.js');
  return verifyGoogleIdentityToken(jwt, process.env.GOOGLE_OAUTH_CLIENT_ID);
};

const server = createEvidenceServer({
  verifyIdentity,
  archiveAdapter,
  ownerAdminToken: process.env.OWNER_ADMIN_TOKEN,
  teraboxClient,
});
server.listen(port, '127.0.0.1', () => {
  process.stdout.write(`Melyqra evidence gateway listening on 127.0.0.1:${port}\n`);
});
