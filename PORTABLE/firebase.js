// Firebase app bootstrap (compat SDK)
// Replace YOUR_API_KEY with your Firebase Web API key.
(function () {
  const firebaseConfig = {
    apiKey: "YOUR_API_KEY",
    authDomain: "redspecter-cb062.firebaseapp.com",
    projectId: "redspecter-cb062"
  };

  if (!window.firebase) {
    console.warn("[firebase] SDK not loaded.");
    return;
  }

  if (!firebase.apps.length) {
    firebase.initializeApp(firebaseConfig);
  }

  // Expose globals for simple non-module scripts.
  window.auth = firebase.auth();
  window.db = firebase.firestore();
})();
