import { FAKE } from "./fake-secrets.ts";

/** Every kind of problem once. `secrets` lists the values that must never be shown. */
export const vulnerable = {
  secrets: [
    FAKE.stripeLive,
    FAKE.serviceRole,
    FAKE.databaseUrl,
    FAKE.generated,
    FAKE.github,
    FAKE.password,
    FAKE.privateKey,
  ],
  files: {
    "package.json": JSON.stringify({
      name: "vulnerable-shop",
      dependencies: { express: "5.0.0", "@supabase/supabase-js": "2.0.0" },
    }),
    ".gitignore": "node_modules\n",
    ".env": `DATABASE_URL=${FAKE.databaseUrl}\nSESSION_SECRET=${FAKE.generated}\nPORT=3000\n`,
    "src/billing.ts": `export const stripe = new Stripe("${FAKE.stripeLive}");\n`,
    "src/admin.ts": `const key = "${FAKE.serviceRole}";\nexport const admin = createClient(url, key);\n`,
    "src/client.ts": "export const s = import.meta.env.VITE_ADMIN_SECRET;\n",
    "src/server.ts": [
      'import { exec } from "node:child_process";',
      "app.use(cors({ origin: true, credentials: true }));",
      "app.use(session({ secret: 'keyboard cat', cookie: { httpOnly: false } }));",
      "app.get('/a', (req) => eval(req.query.code));",
      "app.get('/b', (req) => db.query(`SELECT * FROM users WHERE id = ${req.query.id}`));",
      "app.get('/c', (req) => exec(`convert ${req.query.file}`));",
      "jwt.verify(token, key, { algorithms: ['none'] });",
      "https.request({ rejectUnauthorized: false });",
      "",
    ].join("\n"),
    "src/page.tsx": "export const P = ({ h }) => <p dangerouslySetInnerHTML={{ __html: h }} />;\n",
    "config/app.yaml": `smtp_password: ${FAKE.password}\n`,
    "deploy/server.key": FAKE.privateKey,
    ".npmrc": `//npm.pkg.github.com/:_authToken=${FAKE.github}\n`,
    "supabase/config.toml": '[api]\nschemas = ["public"]\n\n[functions.hook]\nverify_jwt = false\n',
    "supabase/migrations/001_init.sql": [
      "create table public.orders (id bigint);",
      "create table public.profiles (id uuid);",
      "alter table public.profiles enable row level security;",
      'create policy "anyone" on public.profiles for update using (true);',
      "",
    ].join("\n"),
  },
} as const;

/** The same features done well, plus things that look like problems and are not. */
export const clean = {
  files: {
    "package.json": JSON.stringify({
      name: "clean-shop",
      dependencies: { express: "5.0.0", helmet: "8.0.0", "@supabase/supabase-js": "2.0.0" },
    }),
    ".gitignore": "node_modules\n.env\n",
    ".env": `DATABASE_URL=${FAKE.databaseUrl}\nSESSION_SECRET=${FAKE.generated}\nVITE_SUPABASE_ANON_KEY=${FAKE.anon}\n`,
    ".env.example":
      "DATABASE_URL=postgres://user:password@localhost:5432/app\nSESSION_SECRET=your-secret-here\nAPI_TOKEN=\n",
    "README.md": "Set `API_KEY=xxxxxxxxxxxxxxxxxxxx` and run eval(x).\n",
    "src/client.ts": `createClient(url, "${FAKE.anon}");\ncreateClient(url, "${FAKE.supabasePublishable}");\n`,
    "src/server.ts": [
      'import { execFile } from "node:child_process";',
      "app.use(helmet());",
      "app.use(cors({ origin: ['https://shop.example.com'], credentials: true }));",
      "app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: true, secure: true } }));",
      "app.get('/b', (req) => db.query('SELECT * FROM users WHERE id = $1', [req.query.id]));",
      "app.get('/c', (req) => execFile('convert', [req.query.file]));",
      "jwt.verify(token, key, { algorithms: ['HS256'] });",
      "mailer.createTransport({ port: 587, secure: false });",
      "",
    ].join("\n"),
    "src/labels.ts": [
      'export const passwordLabel = "Enter your password";',
      'export const tokenUrl = "https://login.example.com/oauth/token";',
      'export const RESET_PASSWORD_TOKEN = "auth.reset-password.token";',
      "export const apiKey = process.env.API_KEY;",
      'export const firebase = { apiKey: "AIzaSyD4mXq8R2vT6wZ1yB3nC5pF7hJ9kL0sGaE" };',
      "",
    ].join("\n"),
    "src/labels.de.json": '{ "password": "Passwort vergessen?", "token": "Zugangsschlüssel1234" }',
    "supabase/config.toml": 's3_secret_key = "env(S3_SECRET_KEY)"\n',
    "supabase/migrations/001_init.sql": "create table orders (id bigint, user_id uuid);\n",
    "supabase/migrations/002_rls.sql": [
      "alter table orders enable row level security;",
      'create policy "own" on orders for all to authenticated using ((select auth.uid()) = user_id);',
      "",
    ].join("\n"),
  },
} as const;
