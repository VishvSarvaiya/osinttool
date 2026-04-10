// Firebase auth helpers (simple globals)
function signup(email, password) {
  if (!window.auth) {
    alert("Firebase auth is not initialized.");
    return;
  }
  window.auth
    .createUserWithEmailAndPassword(email, password)
    .then(() => {
      alert("Signup success");
    })
    .catch((err) => alert(err.message));
}

function login(email, password) {
  if (!window.auth) {
    alert("Firebase auth is not initialized.");
    return;
  }
  window.auth
    .signInWithEmailAndPassword(email, password)
    .then(() => {
      alert("Login success");
    })
    .catch((err) => alert(err.message));
}

function logout() {
  if (!window.auth) {
    alert("Firebase auth is not initialized.");
    return;
  }
  window.auth.signOut().catch((err) => alert(err.message));
}
