// **The confirmed address becomes the subject.** The last step for a service provider that takes confirmed
// addresses. The account has been looked up again, so this reads what the store holds now. The address
// goes into both the NameID and `IDPEmail` of the assertion.
//
// Anything else throws, which stops the sign-in: an address that isn't confirmed is never handed on,
// whatever the steps before this one did.
function result(transformationContext) {
  var a = transformationContext.attributeMap;
  if (a.addressPassthrough === true) {
    return a;
  }
  var account = a.account;
  var confirmed = (account == null || account.confirmedAddress == null) ? null : String(account.confirmedAddress).toLowerCase();
  if (a.addressRefused === true || a.addressCandidate == null || confirmed !== String(a.addressCandidate)) {
    throw "confirmed-address-subject: " + a.subject + " has no confirmed address in the provider's domain";
  }
  a.subject = confirmed;
  return a;
}
