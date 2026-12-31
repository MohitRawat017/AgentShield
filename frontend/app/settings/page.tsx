import { Globe, HardDrive, KeyRound, Network, Wrench } from "lucide-react";
import type { Metadata } from "next";
import { apiOrigin, DEFAULT_API_ORIGIN } from "../_shell/origin";
import styles from "./settings.module.css";

export const metadata: Metadata = { title: "Settings" };

/**
 * Read-only facts about how the frontend connects to the API. There are no
 * inputs and nothing is stored: the server has no settings endpoint.
 */
export default function SettingsPage() {
  return (
    <main className={styles.main} id="main" tabIndex={-1}>
      <h1>Settings</h1>
      <p className={styles.lede}>
        This page is read-only. It has no inputs and stores nothing. It
        describes where the frontend sends requests and what it keeps.
      </p>

      <section className={styles.panel} aria-labelledby="settings-connection">
        <h2 id="settings-connection">Connection and privacy</h2>
        <dl className={styles.facts}>
          <div className={styles.fact}>
            <dt>
              <Globe aria-hidden="true" size={18} /> API destination
            </dt>
            <dd>
              {apiOrigin ? (
                <code>{apiOrigin}</code>
              ) : (
                <>
                  The configured API origin is invalid, so the LLM Arena, Agent
                  Security and the API status check are disabled. It must be an
                  HTTPS origin, or HTTP on <code>localhost</code> or{" "}
                  <code>127.x.x.x</code>, with no path, query, fragment or
                  credentials.
                </>
              )}
            </dd>
          </div>
          <div className={styles.fact}>
            <dt>
              <Wrench aria-hidden="true" size={18} /> Set at build time
            </dt>
            <dd>
              The destination comes from{" "}
              <code>NEXT_PUBLIC_AGENTSHIELD_API_ORIGIN</code> when the frontend
              is built, and defaults to <code>{DEFAULT_API_ORIGIN}</code>.
              Changing it needs a new build. A production build also writes it
              into the Content-Security-Policy and stops with an error when the
              policy cannot name it, such as an IPv6 address like{" "}
              <code>[::1]</code>.
            </dd>
          </div>
          <div className={styles.fact}>
            <dt>
              <Network aria-hidden="true" size={18} /> Cross-origin access
            </dt>
            <dd>
              The API must allow this frontend's origin (the scheme, host and
              port in your address bar) in <code>AGENTSHIELD_CORS_ORIGINS</code>
              , or the browser blocks the API's responses. When that variable is
              unset or empty, the API reads{" "}
              <code>RED_COUNCIL_CORS_ORIGINS</code> instead. When both are
              unset, it allows a few local development origins, including{" "}
              <code>http://localhost:3000</code>.
            </dd>
          </div>
          <div className={styles.fact}>
            <dt>
              <KeyRound aria-hidden="true" size={18} /> Tokens and secrets
            </dt>
            <dd>
              API tokens and test secrets are entered on the LLM Arena and Agent
              Security pages. They stay in that page's memory, are cleared when
              you reload or leave the page, and are sent only to the API
              destination above.
            </dd>
          </div>
          <div className={styles.fact}>
            <dt>
              <HardDrive aria-hidden="true" size={18} /> Nothing saved
            </dt>
            <dd>
              The frontend saves no settings: no cookies, local storage or
              session storage. The server has no settings endpoint, so there is
              nothing to change here.
            </dd>
          </div>
        </dl>
      </section>
    </main>
  );
}
