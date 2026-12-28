// **Signing in right after choosing a new password.** Curity signs a person in from the link in the mail
// without looking at whether the account is active. This runs in every sign-in with a password, before
// the second factor:
//
// - An active account passes.
// - An account whose address was never confirmed becomes active, since the link in the mail proves the
//   address. `unconfirmedEmails` and `unconfirmedActive` are what the next action writes to the account.
// - An account that was deactivated or erased is refused.
function result(transformationContext) {
  var a = transformationContext.attributeMap;
  delete a.unconfirmedEmails;
  delete a.unconfirmedActive;
  var account = a.account;
  if (account == null) {
    throw "post-reset-confirm-assess: no account was looked up for " + a.subject;
  }
  if (account.erased != null) {
    throw "post-reset-confirm-assess: account " + a.subject + " has been erased";
  }
  if (account.active === true) {
    return a;
  }
  var emails = account.emails;
  if (emails == null || emails.length == null || emails.length === 0) {
    throw "post-reset-confirm-assess: inactive account " + a.subject + " has no unverified email";
  }
  var first = emails[0];
  if (first == null || first.verified !== false || first.value == null || String(first.value) === "") {
    throw "post-reset-confirm-assess: account " + a.subject + " is deactivated";
  }
  var updatedEmails = [];
  for (var i = 0; i < emails.length; i++) {
    var e = emails[i];
    if (i === 0) {
      var copy = {};
      for (var k in e) {
        if (Object.prototype.hasOwnProperty.call(e, k)) {
          copy[k] = e[k];
        }
      }
      copy.value = String(first.value);
      copy.verified = true;
      if (copy.primary == null) {
        copy.primary = true;
      }
      updatedEmails.push(copy);
    } else {
      updatedEmails.push(e);
    }
  }
  a.unconfirmedEmails = updatedEmails;
  a.unconfirmedActive = true;
  return a;
}
