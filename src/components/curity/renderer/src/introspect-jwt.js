// **Only an access token is exchanged for a JWT.** Curity's own procedure hands out a JWT for a refresh
// token too, and an api would then accept a refresh token.
//
// Anything whose `purpose` isn't `access_token` is answered as not active, which Curity sends as
// `204 No Content`.
function result(context) {
  var defaultAtJwtIssuer = context.getDefaultAccessTokenJwtIssuer();
  if (
    defaultAtJwtIssuer &&
    context.presentedToken &&
    context.presentedToken.active &&
    context.presentedToken.data &&
    context.presentedToken.data.purpose === "access_token" &&
    context.delegation
  ) {
    return {
      jwt: defaultAtJwtIssuer.issue(context.presentedToken.data, context.delegation),
      active: true
    };
  }
  return { active: false };
}
