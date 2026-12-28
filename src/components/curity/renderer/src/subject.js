// **The subject of a token is the account's id and not its username.** `sub` must never be given to
// somebody else (OpenID Connect), and a username can be. It runs last in every sign-in with a password,
// since the second factor finds the account by its username.
function result(transformationContext) {
  var attributes = transformationContext.attributeMap;
  var account = attributes.account;
  if (account == null || account.id == null) {
    throw "subject-to-account-id: no account was looked up for " + attributes.subject;
  }
  attributes.subject = String(account.id);
  return attributes;
}
