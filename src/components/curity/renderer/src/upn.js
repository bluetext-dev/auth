// **A username that Microsoft Entra ID accepts** as the first part of a user principal name: letters,
// digits, `.`, `-` and `_`, at most 64 characters, and no dot first or last.
function result(validationContext) {
  var errors = {};
  var name = validationContext.request.getFormParameter("userName");
  if (name == null) {
    return errors;
  }
  name = String(name);
  if (name.length < 1 || name.length > 64 || !/^[A-Za-z0-9._-]+$/.test(name) ||
      name.charAt(0) === "." || name.charAt(name.length - 1) === ".") {
    errors.userName = "validation.error.username.upn";
  }
  return errors;
}
