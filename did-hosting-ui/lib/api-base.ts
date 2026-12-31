/** The API base the wallet talks to on the page's behalf (SIOPv2 login,
 *  step-up). The UI is served same-origin with the did-hosting-control API at
 *  `/api`, which resolves the wallet's `${baseUrl}/trust-tasks` and
 *  `${baseUrl}/auth/challenge`. There is no way to name another origin: the
 *  session is in cookies the API takes only from the console's own. */
export function getApiBase(): string {
  return (typeof window !== "undefined" ? window.location.origin : "") + "/api";
}
