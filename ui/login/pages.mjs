// The login pages. Each one is a tree of Design components with no CSS of its own.
//
// Text in double braces and `{% ... %}` blocks is askama syntax: the server fills it in
// for each request, and escapes every value. React leaves it alone.

import { createElement as h, Fragment } from 'react'
import {
  Alert,
  Avatar,
  Box,
  Button,
  CheckList,
  Container,
  Field,
  Input,
  Section,
  Spinner,
  Stack,
} from '@studiolambda/design'
import { Check, Info, KeyRound } from 'lucide-react'

/** The components the pages use. The stylesheet holds their styles and nothing else. */
export const components = [
  'Alert',
  'Avatar',
  'Box',
  'Button',
  'CheckList',
  'Container',
  'Field',
  'Input',
  'Section',
  'Spinner',
  'Stack',
]

/**
 * Stands in for the initials of a person while a page is rendered. Avatar takes them from a
 * name, and only the server has that, so `render.mjs` puts the askama field in its place.
 * It is a letter of its own word, so Avatar keeps it as it is.
 */
export const initialsMark = '〇'

/** The person a page is about, or the placeholder of someone it does not know. */
function Person({ isKnown = false }) {
  const placeholder = h(Avatar, { size: 'large' })

  if (!isKnown) {
    return placeholder
  }

  return h(
    Fragment,
    null,
    '{% if initials.is_empty() %}',
    placeholder,
    '{% else %}',
    h(Avatar, { 'size': 'large', 'name': initialsMark, 'aria-hidden': true }),
    '{% endif %}',
  )
}

/**
 * Puts a page in the middle of the window: who or what it is about, a few words, and what
 * there is to do.
 *
 * `name` tells the browser which page this is. A page with another name comes in from the
 * side, and the same one again, such as a form with an error, stays where it is. See
 * `motion.css`.
 */
function Page({ name, media, title, lead, gap, children }) {
  return h(
    Container,
    { as: 'main', size: 'reading', placement: 'center' },
    h(
      Section,
      {
        level: 1,
        titleSize: 'heading',
        align: 'center',
        gap: 'large',
        media,
        title,
        description: lead,
        style: { viewTransitionName: name, viewTransitionClass: 'page' },
      },
      children !== undefined && h(Stack, { align: 'center' }, h(Box, { size: 'small' }, h(Stack, { gap }, children))),
    ),
  )
}

/** What went wrong with the form below it. */
function FormError() {
  return h(
    Fragment,
    null,
    '{% if let Some(error) = error %}',
    h(Alert, { status: 'error', role: 'alert' }, '{{ error }}'),
    '{% endif %}',
  )
}

/** The email and password form. */
function Login() {
  return h(
    Page,
    {
      name: 'login',
      media: h(Person),
      title: 'Welcome',
      lead: 'Sign in to continue.',
    },
    h(FormError),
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
            size: 'large',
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
          h(Input, {
            size: 'large',
            type: 'password',
            name: 'password',
            autoComplete: 'current-password',
            required: true,
          }),
        ),
        h(Button, { type: 'submit', variant: 'solid', size: 'large' }, 'Sign in'),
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
        h(Button, { type: 'submit', variant: 'soft', size: 'large' }, h(KeyRound, { size: 18 }), 'Sign in with a passkey'),
      ),
    ),
    '{% endif %}',
  )
}

/** Asks for the second factor, after the password. */
function Totp() {
  return h(
    Page,
    {
      name: 'totp',
      media: h(Person, { isKnown: true }),
      title: 'Enter your code',
      lead: 'Open your authenticator app and type the code it shows.',
    },
    h(FormError),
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
            size: 'large',
            name: 'code',
            autoComplete: 'one-time-code',
            autoCapitalize: 'none',
            spellCheck: false,
            required: true,
            autoFocus: true,
          }),
        ),
        h(Button, { type: 'submit', variant: 'solid', size: 'large' }, 'Sign in'),
      ),
    ),
  )
}

/** What a signed-in user sees when there is nowhere to send them. */
function SignedIn() {
  return h(Page, {
    name: 'signed-in',
    media: h(Person, { isKnown: true }),
    title: 'You are all set',
    lead: 'You are signed in as {{ email }}. You can close this page.',
  })
}

/** The form behind an invite or recovery link. */
function SetPassword() {
  return h(
    Page,
    {
      name: 'set-password',
      media: h(Person, { isKnown: true }),
      title: 'Set your password',
      lead: 'Choose a password for {{ email }}.',
    },
    h(FormError),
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
            size: 'large',
            type: 'password',
            name: 'password',
            autoComplete: 'new-password',
            required: true,
            autoFocus: true,
          }),
        ),
        h(Button, { type: 'submit', variant: 'solid', size: 'large' }, 'Set password'),
      ),
    ),
  )
}

/** A few words and a way to the login page: a refusal, a failure, or a thing that is done. */
function Notice() {
  return h(
    Page,
    {
      name: 'notice',
      media: h(
        Fragment,
        null,
        '{% if is_done %}',
        h(Check, { size: 26 }),
        '{% else %}',
        h(Info, { size: 26 }),
        '{% endif %}',
      ),
      title: '{{ title }}',
      lead: '{{ message }}',
    },
    h(Button, { href: '/login', variant: 'soft', size: 'large' }, 'Go to sign in'),
  )
}

/** Asks whether an application may see what it asks for. */
function Consent() {
  return h(
    Page,
    {
      name: 'consent',
      media: h(Person, { isKnown: true }),
      title: '{{ client }} wants to sign you in',
      lead: 'You are signed in as {{ email }}. It will be able to:',
      gap: 'large',
    },
    h(CheckList, null, '{% for line in scopes %}', h('li', null, '{{ line }}'), '{% endfor %}'),
    h(
      'form',
      { method: 'post', action: '/consent' },
      h(
        Stack,
        { gap: 'small' },
        h('input', { type: 'hidden', name: 'csrf', value: '{{ csrf }}' }),
        h('input', { type: 'hidden', name: 'return_to', value: '{{ return_to }}' }),
        h(Button, { type: 'submit', name: 'decision', value: 'approve', variant: 'solid', size: 'large' }, 'Allow'),
        h(Button, { type: 'submit', name: 'decision', value: 'deny', variant: 'soft', size: 'large' }, 'Deny'),
      ),
    ),
  )
}

/** Asks whether to sign out, when the request does not prove which login it means. */
function SignOut() {
  return h(
    Page,
    {
      name: 'sign-out',
      media: h(Person, { isKnown: true }),
      title: 'Sign out?',
      lead: 'You are signed in as {{ email }}.',
    },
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
        h(Button, { type: 'submit', name: 'confirm', value: 'yes', variant: 'solid', size: 'large' }, 'Sign out'),
      ),
    ),
  )
}

/** Sends the browser on after a form. The link is for a browser that does not follow. */
function Forward() {
  return h(
    Page,
    {
      name: 'forward',
      media: h(Spinner),
      title: 'One moment',
      lead: 'You are being sent on.',
    },
    h(Button, { href: '{{ location }}', variant: 'soft', size: 'large' }, 'Continue'),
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
