// **The username as the account has it, and not as it was typed.** Usernames match whatever their case, so
// `ALICE` finds the account `alice`, and Curity would then carry `ALICE` into every token, where an api
// takes it for somebody else. It runs first in every sign-in with a password, so the second factor sees
// the stored form too.
function result(transformationContext) {
  var attributes = transformationContext.attributeMap;
  var account = attributes.account;
  if (account == null || account.userName == null) {
    throw "subject-to-stored-username: no account was looked up for " + attributes.subject;
  }
  attributes.subject = String(account.userName);
  return attributes;
}
