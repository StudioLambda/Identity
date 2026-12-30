// The login pages. Each one is a tree of Design components with no CSS of its own.
//
// Text in double braces and `{% ... %}` blocks is askama syntax: the server fills it in
// for each request, and escapes every value. React leaves it alone.

import { createElement as h, Fragment } from 'react'
import { Alert, Box, Button, Container, Field, Heading, Input, Stack, Text } from '@studiolambda/design'

/** The components the pages use. The stylesheet holds their styles and nothing else. */
export const components = ['Alert', 'Box', 'Button', 'Container', 'Field', 'Heading', 'Input', 'Stack', 'Text']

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
  )
}

export const pages = {
  login: { title: 'Sign in', body: Login },
}
