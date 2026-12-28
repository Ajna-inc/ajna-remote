// The decisions that protect a connection, kept apart so they can be tested.

/** Whether Allow may be pressed: an unknown computer needs its code typed in. */
export const mayAllow = (trusted: boolean, typed: string) => trusted || /^\d{6}$/.test(typed.replace(/[\s-]/g, ""));

/** A password was not taken, so asking a person there can be offered. */
export const asksInstead = (error: string) =>
  /did not prove it knows the password|Password access is turned off|enter (their|its) computer code/.test(error);

/** An error that must not be missed: someone may be in the way. */
export const isWarning = (error: string) => error.startsWith("Security warning");
