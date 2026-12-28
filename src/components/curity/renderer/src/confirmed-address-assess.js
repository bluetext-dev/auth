// **Which email address a sign-in may hand on, and whether its owner has confirmed it.** Runs after
// `require-mfa`, for a service provider that takes confirmed addresses, with the account in
// `attributes.account`. The actions after it act on what it sets:
//
//   addressPassthrough  the username is an address in another domain, and is handed on as it is
//   addressRefused      the account has no address in the provider's domain, or the username itself
//                       claims to be one: the sign-in is refused
//   addressCandidate    the account's address in that domain, in lowercase
//   addressUnconfirmed  the account hasn't confirmed that address, so a code is mailed to it first
//
// What is kept is the address that was confirmed and not only that one was, so a new address has to be
// confirmed again. The renderer fills in the domain.
function result(transformationContext) {
  var a = transformationContext.attributeMap;
  var domain = "@DOMAIN@";
  a.addressPassthrough = false;
  a.addressRefused = false;
  a.addressUnconfirmed = false;
  var subject = String(a.subject).toLowerCase();
  var at = subject.lastIndexOf("@");
  if (at !== -1 && subject.substring(at + 1) !== domain) {
    a.addressPassthrough = true;
    return a;
  }
  if (at !== -1) {
    // A username that is itself an address in this domain proves nothing about the mailbox.
    a.addressRefused = true;
    return a;
  }
  var account = a.account;
  var email = null;
  if (account != null && account.emails != null) {
    var list = account.emails;
    for (var i = 0; i < list.length; i++) {
      var e = list[i];
      var v = (e != null && e.value != null) ? String(e.value) : String(e);
      if (email == null || (e != null && e.primary == true)) {
        email = v;
      }
    }
  }
  var parts = email == null ? [] : email.toLowerCase().split("@");
  if (parts.length !== 2 || parts[0] === "" || parts[1] !== domain) {
    a.addressRefused = true;
    return a;
  }
  email = parts[0] + "@" + parts[1];
  var confirmed = (account.confirmedAddress == null) ? null : String(account.confirmedAddress).toLowerCase();
  a.addressCandidate = email;
  a.addressUnconfirmed = confirmed !== email;
  return a;
}
