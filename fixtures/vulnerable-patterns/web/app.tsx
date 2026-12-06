// Intentionally vulnerable test fixture for Q-SHIELD pattern rules.
// The routes below are never mounted anywhere.
import child_process from "node:child_process";
import https from "node:https";
import jwt from "jsonwebtoken";
import yaml from "js-yaml";
import pickle from "pickle";

export function run(req, res) {
  // Dynamic evaluation of caller-supplied code.
  eval(req.query.code);

  // Shell construction from request data.
  child_process.exec("convert " + req.query.file);
  const out = child_process.check_output(cmd, { shell: true });

  // SQL assembled by concatenation.
  const q = "SELECT * FROM users WHERE id = " + req.query.id;

  // Markup sink that bypasses escaping.
  return <div dangerouslySetInnerHTML={{ __html: req.body.comment }} />;
}

export const sql = "SELECT * FROM accounts WHERE owner = '" + req.params.owner;
export const html = (el) => { el.innerHTML = req.body.html; };
export const traversal = fs.readFileSync("../../" + req.query.name);
export const fetchUser = (user) => http.get(user.profileUrl);
export const template = render_template_string(req.body.tpl);

// Transport verification disabled.
export const agent = new https.Agent({ rejectUnauthorized: false });
export const client = { verify: false, tls_version: SSLv3 };
export const legacy = { danger_accept_invalid_certs: true };

// Authentication bypasses.
export const claims = jwt.verify(token, key, { algorithms: ["none"] });
export const decoded = jwt.decode(token);
export const tenant = req.headers["x-user-id"];

// Unsafe deserialisation.
export const settings = yaml.load(req.body.config);
export const state = pickle.loads(req.body.blob);

// Non-cryptographic randomness used for a security value.
export const nonce = Math.random();
