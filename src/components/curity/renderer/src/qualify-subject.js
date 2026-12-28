// **A username becomes an address**, for a service provider that wants `<username>@<domain>` as the NameID.
// It runs last, since everything before it finds the account by its username. A username that already is
// an address stays as it is. The renderer fills in the domain.
function result(transformationContext) {
  var attributes = transformationContext.attributeMap;
  var domain = "@DOMAIN@";
  var subject = String(attributes.subject);
  attributes.subject = subject.indexOf("@") === -1 ? subject + "@" + domain : subject;
  return attributes;
}
