// The login pages. Each one is a tree of Design components with no CSS of its own.
//
// Text in double braces and `{% ... %}` blocks is askama syntax: the server fills it in
// for each request, and escapes every value. React leaves it alone.

import { createElement as h } from 'react'
import { Alert, Box, Button, CheckList, Container, Field, Heading, Input, Stack, Text } from '@studiolambda/design'

/** The components the pages use. The stylesheet holds their styles and nothing else. */
export const components = ['Alert', 'Box', 'Button', 'CheckList', 'Container', 'Field', 'Heading', 'Input', 'Stack', 'Text']

/** Wraps a page in the narrow, centered card every login page shares. */
function Page({ title, lead, children }) {
  return h(
    Container,
    { as: 'main', size: 'reading' },
    h(
      Stack,
      { align: 'center', gap: 'large' },
      h('div', null),
      h(
        Box,
        { surface: 'card', padding: 'surface', size: 'small' },
        h(
          Stack,
          { gap: 'large' },
          h(Stack, { gap: 'small' }, h(Heading, { level: 1, size: 'heading' }, title), h(Text, { tone: 'soft' }, lead)),
          children,
        ),
      ),
    ),
  )
}

/** The email and password form. */
function Login() {
  return h(
    Page,
    { title: 'Sign in', lead: 'Use your email address and your password.' },
    '{% if let Some(error) = error %}',
    h(Alert, { status: 'error', role: 'alert' }, '{{ error }}'),
    '{% endif %}',
    h(
      'form',
      { method: 'post', action: '/login' },
      h(
        Stack,
        { gap: 'medium' },
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h('input', { type: 'hidden', name: 'return_to', value: '{{ return_to }}' }),
        h(
          Field,
          { label: 'Email', name: 'email' },
          h(Input, {
            type: 'email',
            name: 'email',
            defaultValue: '{{ email }}',
            autoComplete: 'username',
            autoCapitalize: 'none',
            spellCheck: false,
            required: true,
            autoFocus: true,
          }),
        ),
        h(
          Field,
          { label: 'Password', name: 'password' },
          h(Input, { type: 'password', name: 'password', autoComplete: 'current-password', required: true }),
        ),
        h(Button, { type: 'submit', variant: 'solid' }, 'Sign in'),
      ),
    ),
    '{% if has_passkeys %}',
    // `passkey.js` shows this form where the browser has passkeys, and fills it in.
    h(
      'form',
      { method: 'post', action: '/login/passkey', id: 'passkey', hidden: true },
      h(
        Stack,
        null,
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h('input', { type: 'hidden', name: 'return_to', value: '{{ return_to }}' }),
        h('input', { type: 'hidden', name: 'ceremony' }),
        h('input', { type: 'hidden', name: 'credential' }),
        h(Button, { type: 'submit', variant: 'soft' }, 'Sign in with a passkey'),
      ),
    ),
    '{% endif %}',
  )
}

/** Asks for the second factor, after the password. */
function Totp() {
  return h(
    Page,
    { title: 'Enter your code', lead: 'Open your authenticator app and type the code it shows.' },
    '{% if let Some(error) = error %}',
    h(Alert, { status: 'error', role: 'alert' }, '{{ error }}'),
    '{% endif %}',
    h(
      'form',
      { method: 'post', action: '/login/totp' },
      h(
        Stack,
        { gap: 'medium' },
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h('input', { type: 'hidden', name: 'return_to', value: '{{ return_to }}' }),
        h(
          Field,
          { label: 'Code', name: 'code', hint: 'Without your app, type one of your recovery codes.' },
          h(Input, {
            name: 'code',
            autoComplete: 'one-time-code',
            autoCapitalize: 'none',
            spellCheck: false,
            required: true,
            autoFocus: true,
          }),
        ),
        h(Button, { type: 'submit', variant: 'solid' }, 'Sign in'),
      ),
    ),
  )
}

/** What a signed-in user sees when there is nowhere to send them. */
function SignedIn() {
  return h(Page, { title: 'You are signed in', lead: 'You are signed in as {{ email }}. You can close this page.' })
}

/** The form behind an invite or recovery link. */
function SetPassword() {
  return h(
    Page,
    { title: 'Set your password', lead: 'Choose a password for {{ email }}.' },
    '{% if let Some(error) = error %}',
    h(Alert, { status: 'error', role: 'alert' }, '{{ error }}'),
    '{% endif %}',
    h(
      'form',
      { method: 'post', action: '{{ action }}' },
      h(
        Stack,
        { gap: 'medium' },
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h(
          Field,
          { label: 'New password', name: 'password', hint: 'At least {{ minimum }} characters. A few words work well.' },
          h(Input, {
            type: 'password',
            name: 'password',
            autoComplete: 'new-password',
            required: true,
            autoFocus: true,
          }),
        ),
        h(Button, { type: 'submit', variant: 'solid' }, 'Set password'),
      ),
    ),
  )
}

/** A few words and a way to the login page: a refusal, a failure, or a thing that is done. */
function Notice() {
  return h(
    Page,
    { title: '{{ title }}', lead: '{{ message }}' },
    h(Button, { href: '/login', variant: 'soft' }, 'Go to sign in'),
  )
}

/** Asks whether an application may see what it asks for. */
function Consent() {
  return h(
    Page,
    { title: '{{ client }} wants to sign you in', lead: 'You are signed in as {{ email }}. It will be able to:' },
    h(CheckList, null, '{% for line in scopes %}', h('li', null, '{{ line }}'), '{% endfor %}'),
    h(
      'form',
      { method: 'post', action: '/consent' },
      h(
        Stack,
        { gap: 'small' },
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h('input', { type: 'hidden', name: 'return_to', value: '{{ return_to }}' }),
        h(Button, { type: 'submit', name: 'decision', value: 'approve', variant: 'solid' }, 'Allow'),
        h(Button, { type: 'submit', name: 'decision', value: 'deny', variant: 'soft' }, 'Deny'),
      ),
    ),
  )
}

/** Asks whether to sign out, when the request does not prove which login it means. */
function SignOut() {
  return h(
    Page,
    { title: 'Sign out?', lead: 'You are signed in as {{ email }}.' },
    h(
      'form',
      { method: 'post', action: '/oauth/logout' },
      h(
        Stack,
        { gap: 'small' },
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h('input', { type: 'hidden', name: 'client_id', value: '{{ client_id }}' }),
        h('input', { type: 'hidden', name: 'post_logout_redirect_uri', value: '{{ post_logout_redirect_uri }}' }),
        h('input', { type: 'hidden', name: 'state', value: '{{ state }}' }),
        h(Button, { type: 'submit', name: 'confirm', value: 'yes', variant: 'solid' }, 'Sign out'),
      ),
    ),
  )
}

/** Sends the browser on after a form. The link is for a browser that does not follow. */
function Forward() {
  return h(
    Page,
    { title: 'One moment', lead: 'You are being sent on.' },
    h(Button, { href: '{{ location }}', variant: 'soft' }, 'Continue'),
  )
}

export const pages = {
  login: {
    title: 'Sign in',
    head: ['{% if has_passkeys %}<script defer src="%passkey.js%"></script>{% endif %}'],
    body: Login,
  },
  totp: { title: 'Enter your code', body: Totp },
  'signed-in': { title: 'Signed in', body: SignedIn },
  'set-password': { title: 'Set your password', body: SetPassword },
  consent: { title: 'Allow {{ client }}', body: Consent },
  'sign-out': { title: 'Sign out', body: SignOut },
  notice: { title: '{{ title }}', body: Notice },
  forward: {
    title: 'One moment',
    head: ['<meta http-equiv="refresh" content="0;url={{ location }}">'],
    body: Forward,
  },
}
