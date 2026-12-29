# Confirming an account for someone whose code never arrived

A new account is confirmed with a six-digit code, sent by mail. When somebody never receives the
code, an admin can confirm the account for them.

## The operation

It goes through Curity's own account API, called by the admin with their own token. No system
holds a credential for it.

    mutation ($id: String!) {
      updateAccountById(input: { accountId: $id, fields: { active: true } }) { account { id active } }
    }

The address is `/um/graphql/admin` (endpoint `um-graphql`, exported as `curity/user-management`).
The server has it only when one of the system's clients may ask for the scope `user_management_admin`.
The token needs the scopes `user_management_admin` and `admin`, and its owner the role `admin`.
No password is set or shown: the person chose theirs when they signed up. They can sign in as soon
as the account is active.

A system that offers this on a page of its own should narrow it: confirm only an account that is
inactive and new, and whose address the system knows from somewhere else, such as an invitation;
limit how often it can be done; record who confirmed what and when; and mail the
address a notice that an administrator confirmed it.

## What an admin's token may change

`group-authz` uses Curity's `attribute` authorization manager, for tokens whose claim `groups`
contains `admin`. It allows:

- reading `account`;
- updating `account.active` (this operation, and deactivation), `account.roles` and `account.name`
  ([set-name.md](../accounts/set-name.md)).

Creating or deleting an account, and changing any other field (`userName`, `password`, `emails`,
`devices`), are denied by default. When a system contributes
`account-deletion = [{ allowed = true }]`, the renderer adds a rule that allows deletion too.

Two things to know when changing those rules:

- `require-subject-match` is set to `false`, because its default, `true`, lets a caller act only on
  their own account.
- A rule for `delete` must name the attribute `account`. Without it the rule never matches, and the
  default for writes decides instead, so that default stays `false`.
