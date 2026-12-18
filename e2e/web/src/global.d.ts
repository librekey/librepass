import type { Outcome, Session } from './rp';

/** Hook the end-to-end test reads through the Chrome DevTools Protocol. */
declare global {
  interface Window {
    __rp: {
      /** Latest finished action, or null before the first one. */
      last: Outcome | null;
      /** Increases once per finished action. */
      seq: number;
      busy: boolean;
      session: Session | null;
      origin: string;
    };
  }
}

export {};
