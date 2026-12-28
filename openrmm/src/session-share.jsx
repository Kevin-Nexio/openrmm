/* session-share.jsx — a new console tab takes over the sign-in of an open one.

   The bearer session stays in sessionStorage, which each tab keeps for itself
   and loses when it closes. A link opened from a ticket starts a new tab, so
   without this it asked for a password and second factor while the console was
   signed in one tab over. The new tab asks the others over a BroadcastChannel:
   same browser profile, same origin, and nothing written to disk. Kept out of
   the components so it can be tested without a browser. */
const SIGNED_OUT_KEY = 'rmm-signed-out'; // this tab stays at the sign-in page until someone signs in on it
const TAB_USER_KEY = 'rmm-tab-user'; // who this tab was last signed in as
const VIEWER_KEY = 'rmm-viewer-device'; // the device this tab was opened for, by the console

// Notes a tab keeps about itself. With the browser's storage blocked or full
// they are lost, which must not get in the way of signing in or out.
const tabNote = {
  get(key) { try { return globalThis.sessionStorage.getItem(key); } catch (e) { return null; } },
  set(key, value) { try { globalThis.sessionStorage.setItem(key, value); } catch (e) {} },
  drop(key) { try { globalThis.sessionStorage.removeItem(key); } catch (e) {} },
};

// scope   the API the session belongs to, so that a console using another server
//         is not offered it. It keeps mistakes apart, not attackers: any script
//         on the origin can open the channel (docs/13-security-rollout.md).
// current () => this tab's { token, user }, or null.
// onSignOut (token) => called when another tab signed that session out.
function createSessionShare({ scope, current, onSignOut, Channel = globalThis.BroadcastChannel, wait = 500, settle = 300 }) {
  let channel = null;
  // No channel (an old browser, storage blocked): every tab signs in by itself.
  try { channel = new Channel('rmm-session:' + scope); } catch (e) {}
  const asking = new Map(); // question id -> what to do with an answer
  const ended = new Set(); // sessions the other tabs signed out

  const receive = (message) => {
    if (!message || typeof message !== 'object') return;
    if (message.type === 'ask') {
      const mine = current();
      if (mine?.token && mine.user?.id) channel.postMessage({ type: 'answer', id: message.id, token: mine.token, userId: mine.user.id });
    } else if (message.type === 'answer') {
      asking.get(message.id)?.(message);
    } else if (message.type === 'signed-out' && message.token) {
      ended.add(message.token);
      onSignOut(message.token);
    }
  };
  if (channel) channel.onmessage = (event) => receive(event.data);

  return {
    // The sessions the other tabs hold, to be tried in order. Empty when there
    // is none, and when the tabs are signed in as different people: choosing
    // one for the technician could open a device with the wrong account. A tab
    // that had someone signed in passes who, and takes over no one else.
    ask(only) {
      if (!channel) return Promise.resolve([]);
      return new Promise((resolve) => {
        const id = Math.random().toString(36).slice(2) + Date.now().toString(36);
        const tokens = new Set();
        const users = new Set();
        const finish = () => { asking.delete(id); resolve(users.size === 1 && (!only || users.has(only)) ? [...tokens].filter((token) => !ended.has(token)) : []); };
        let timer = setTimeout(finish, wait);
        asking.set(id, ({ token, userId }) => {
          if (!token || !userId) return;
          // The first answer is enough to stop waiting for tabs that are not
          // there; the others get a moment to say they are someone else.
          if (!tokens.size) { clearTimeout(timer); timer = setTimeout(finish, settle); }
          tokens.add(token);
          users.add(userId);
        });
        channel.postMessage({ type: 'ask', id });
      });
    },
    // Whether another tab signed it out since this one opened.
    hasEnded(token) { return ended.has(token); },
    // The server ends the session for every tab that shares it. Say so, instead
    // of leaving their screens open until the next request is refused.
    signedOut(token) { if (channel && token) channel.postMessage({ type: 'signed-out', token }); },
  };
}

window.SessionShare = { create: createSessionShare, tabNote, SIGNED_OUT_KEY, TAB_USER_KEY, VIEWER_KEY };
