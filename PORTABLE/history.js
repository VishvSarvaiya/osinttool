// Firebase history helpers (simple globals)
function saveHistory(data) {
  const user = window.auth && window.auth.currentUser;
  if (!user) {
    alert("Login required");
    return;
  }
  if (!window.db) {
    alert("Firestore is not initialized.");
    return;
  }

  window.db
    .collection("history")
    .add({
      userId: user.uid,
      data: data,
      time: new Date()
    })
    .then(() => console.log("Saved"))
    .catch((err) => console.log(err));
}

function getHistory() {
  const user = window.auth && window.auth.currentUser;
  if (!user || !window.db) return;

  window.db
    .collection("history")
    .where("userId", "==", user.uid)
    .get()
    .then((snapshot) => {
      snapshot.forEach((doc) => {
        console.log(doc.data());
      });
    });
}
