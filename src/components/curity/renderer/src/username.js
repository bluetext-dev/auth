// **A username that can be the first part of an email address**: lowercase, no `@`, at most 64 characters.
// `+` isn't allowed either, so it stays free for `name+tag@`. A capital letter is refused and not
// changed, so people sign in with the name they chose.
function result(validationContext) {
  var errors = {};
  var name = validationContext.request.getFormParameter("userName");
  if (name == null) {
    return errors;
  }
  name = String(name);
  if (/[A-Z]/.test(name)) {
    errors.userName = "validation.error.username.lowercase";
    return errors;
  }
  var atom = "[a-z0-9!#$%&'*/=?^_`{|}~-]+";
  var dotAtom = new RegExp("^" + atom + "(\\." + atom + ")*$");
  if (name.length > 64 || !dotAtom.test(name)) {
    errors.userName = "validation.error.username.local-part";
  }
  return errors;
}
