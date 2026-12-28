// **The claims about a person, read from the account by its id.** Curity's own provider looks an account
// up by its username, so it finds nothing once the subject is the account's id. This one takes its place
// under the same name.
//
// `email`, `name` and `preferred_username` are strings, as OpenID Connect has them (Core, 5.1). `roles`
// stays a list of `{ value }`, which the claims `roles`, `groups` and `admin` read.
function result(context) {
  var account = context.accountManager.getById(String(context.subjectAttributes.subject));
  if (account == null) {
    return {};
  }
  var email = null;
  if (account.emails != null) {
    for (var i = 0; i < account.emails.size(); i++) {
      var e = account.emails.get(i);
      if (email == null || e.primary) {
        email = String(e.value);
      }
    }
  }
  var given = account.name != null && account.name.givenName != null ? String(account.name.givenName) : null;
  var family = account.name != null && account.name.familyName != null ? String(account.name.familyName) : null;
  var roles = [];
  if (account.roles != null) {
    for (var j = 0; j < account.roles.size(); j++) {
      roles.push({ value: String(account.roles.get(j).value) });
    }
  }
  var claims = { preferred_username: String(account.userName), roles: roles };
  if (email != null) { claims.email = email; }
  if (given != null) { claims.given_name = given; }
  if (family != null) { claims.family_name = family; }
  var name = [given, family].filter(function (x) { return x != null; }).join(" ");
  if (name !== "") { claims.name = name; }
  return claims;
}
