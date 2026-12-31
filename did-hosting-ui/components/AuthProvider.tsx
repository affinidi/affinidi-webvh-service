import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  api,
  getSession,
  listenForSession,
  restoreSession,
  startSession,
  type ConsoleSession,
} from "../lib/api";
import { clearQueryCache, invalidateQueries } from "../lib/query";

interface AuthState {
  role: "admin" | "owner" | null;
  did: string | null;
  isAuthenticated: boolean;
  /** The saved session has been looked for, so `isAuthenticated: false`
   *  means signed out rather than not known yet. */
  restored: boolean;
  /** The session ended under the operator (expired, revoked, key lost) rather
   *  than by signing out: the screen stays mounted under a sign-in prompt so
   *  unsaved work is not thrown away. */
  sessionExpired: boolean;
  login: (session: ConsoleSession) => void;
  logout: () => void;
}

/** Who the session is for, as the screens show it. */
function claimsOf(session: ConsoleSession): { role: "admin" | "owner" | null; did: string } {
  const role = session.role === "admin" || session.role === "owner" ? session.role : null;
  return { role, did: session.subject };
}

const AuthContext = createContext<AuthState>({
  role: null,
  did: null,
  isAuthenticated: false,
  restored: false,
  sessionExpired: false,
  login: () => {},
  logout: () => {},
});

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<ConsoleSession | null>(null);
  const [restored, setRestored] = useState(false);
  const [sessionExpired, setSessionExpired] = useState(false);
  const sessionExpiredRef = useRef(false);
  sessionExpiredRef.current = sessionExpired;
  // The subject whose reads the cache holds (see the effect on `claims.did`).
  const lastSubject = useRef<string | null>(null);
  // Whether a session is held, for handlers registered once.
  const signedIn = useRef(false);

  useEffect(() => {
    // The session cache lives in memory, restored from IndexedDB — on a fresh
    // page load nothing has populated it yet.
    let cancelled = false;
    void (async () => {
      try {
        await restoreSession();
      } finally {
        if (!cancelled) {
          const saved = getSession();
          if (saved) {
            signedIn.current = true;
            setSession(saved);
          }
          setRestored(true);
        }
      }
    })();

    // The API client found the session gone (expired, revoked, key lost).
    // Only a session that was held can expire; a refused anonymous read says
    // nothing about one.
    const onUnauthorized = () => {
      if (signedIn.current) setSessionExpired(true);
      signedIn.current = false;
      setSession(null);
    };
    window.addEventListener("webvh:unauthorized", onUnauthorized);
    // Another tab signed this session out: that was deliberate, so this tab
    // signs out too rather than offering to sign back in.
    const stopListening = listenForSession({
      onSignedOut: () => {
        signedIn.current = false;
        setSession(null);
        setSessionExpired(false);
        clearQueryCache();
      },
      // Another tab signed in: the browser has one session, so this tab is in
      // it too. A different subject clears the cache (below).
      onSignedIn: (next) => {
        signedIn.current = true;
        setSession(next);
        setSessionExpired(false);
      },
    });
    return () => {
      cancelled = true;
      window.removeEventListener("webvh:unauthorized", onUnauthorized);
      stopListening();
    };
  }, []);

  const login = useCallback((next: ConsoleSession) => {
    startSession(next);
    signedIn.current = true;
    setSession(next);
    setSessionExpired(false);
    // Back from an expired session as the same operator: the panels under
    // the prompt kept their data, but the reads that failed as the session
    // ended hold nothing to show (`ErrorWithRetry` hid them). Read again.
    // A different subject's sign-in clears the cache instead (below).
    if (sessionExpiredRef.current && next.subject === lastSubject.current) {
      void invalidateQueries([]);
    }
  }, []);

  // While a session has expired, the screen under the sign-in prompt keeps
  // rendering as it did — an admin page must not flip to its "admins only"
  // view and drop what was typed — so the last session's claims stay.
  // Nothing is sent with them: there is no session.
  const lastClaims = useRef<{ role: "admin" | "owner" | null; did: string | null }>({
    role: null,
    did: null,
  });
  const claims = useMemo(() => {
    if (session) {
      lastClaims.current = claimsOf(session);
      return lastClaims.current;
    }
    return sessionExpired ? lastClaims.current : { role: null, did: null };
  }, [session, sessionExpired]);

  // Reads are cached per key, not per session: when a different subject signs
  // in, drop what the last one loaded so it is never painted for the next.
  // Not on expiry — the screen under the sign-in prompt keeps its data until
  // the same operator is back.
  useEffect(() => {
    if (!claims.did) return;
    if (lastSubject.current && lastSubject.current !== claims.did) clearQueryCache();
    lastSubject.current = claims.did;
  }, [claims.did]);

  const logout = useCallback(() => {
    // The screen signs out at once, whether or not the control plane answers.
    signedIn.current = false;
    setSession(null);
    setSessionExpired(false);
    clearQueryCache();
    lastSubject.current = null;
    void api.logout();
  }, []);

  return (
    <AuthContext.Provider
      value={{
        ...claims,
        isAuthenticated: session !== null,
        restored,
        sessionExpired,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  return useContext(AuthContext);
}
