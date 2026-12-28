# Setting an account's name

An account made by `operations/bootstrap/bootstrap-admin.sql`, or in any way that asked for no
name, has none. The `name`, `given_name` and `family_name` claims are then absent, and a system that
addresses the person has only their email address.

## Through Curity's account API, with an admin's own session

No system holds a credential for this, and Curity records who did it. The caller needs the role
`admin` and the scopes `user_management_admin` and `admin`. On a page where the admin is signed in
through the gateway, and which routes `/um/graphql/admin` to Curity, run this in the browser's
developer console:

    await (await fetch("/um/graphql/admin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        query: `mutation ($id: String!, $given: String!, $family: String!) {
          updateAccountById(input: { accountId: $id,
            fields: { name: { givenName: $given, familyName: $family } } }) {
            account { id userName name { givenName familyName } } } }`,
        variables: { id: "<account id>", given: "<given name>", family: "<family name>" },
      }),
    })).json()

The result shows the account with its new name.

## When it reaches tokens

At the person's next sign-in. The claims are filled from the account
(`src/components/curity/renderer/src/claims.js`): `given_name` and `family_name` from the name's
parts, and `name` as the two joined with a space. A refresh keeps the claims the sign-in gave, so a
session that is already open keeps the old ones until the person signs in again.

## Fallback: in the store, by an operator

    UPDATE accounts
       SET attributes = jsonb_set(attributes, '{name}',
             jsonb_build_object('givenName', '<given>', 'familyName', '<family>'), true),
           updated = extract(epoch FROM now())::bigint
     WHERE account_id = '<account id>';

Run it as the store's admin in one transaction, and write down what was changed and why.
