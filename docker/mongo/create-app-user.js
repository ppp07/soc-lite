// Creates the least-privilege application user: readWrite on ONE database, nothing else.
// The application never uses the root account.
//
// Runs automatically on the first start of an empty volume (mounted into
// /docker-entrypoint-initdb.d). For an existing volume run scripts/create-mongo-app-user.sh.
// Credentials come from the container environment; nothing is hard-coded here.
const appUser = process.env.MONGO_APP_USERNAME;
const appPassword = process.env.MONGO_APP_PASSWORD;
const appDb = process.env.MONGO_APP_DB || "soclite";
if (!appUser || !appPassword) {
  throw new Error("MONGO_APP_USERNAME and MONGO_APP_PASSWORD must be set");
}
const target = db.getSiblingDB(appDb);
const roles = [{ role: "readWrite", db: appDb }];
if (target.getUser(appUser)) {
  target.updateUser(appUser, { pwd: appPassword, roles });
  print(`updated application user '${appUser}' on '${appDb}'`);
} else {
  target.createUser({ user: appUser, pwd: appPassword, roles });
  print(`created application user '${appUser}' on '${appDb}'`);
}
