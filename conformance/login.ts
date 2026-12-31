// Draws the pages of Identity for the browser of the suite.
//
// That browser is HtmlUnit, which cannot parse the script of the pages, a React app, so what
// is here must be old syntax once run.sh has taken the types out. The suite tests the protocol
// and not the pages, so nginx.conf serves this file in its place. It reads the same data and
// posts the same fields.

var data = JSON.parse(document.getElementById('page')!.textContent!)
var root = document.getElementById('root')!

function add(parent: Element, name: string, attributes: Record<string, string>, text?: string) {
  var element = document.createElement(name)

  Object.keys(attributes).forEach(function (key) {
    element.setAttribute(key, attributes[key])
  })

  element.textContent = text || ''

  return parent.appendChild(element)
}

function addForm(action: string) {
  var form = add(root, 'form', { method: 'post', action: action })

  add(form, 'input', { type: 'hidden', name: 'csrf', value: data.csrf })
  add(form, 'input', { type: 'hidden', name: 'return_to', value: data.return_to })

  return form
}

if (data.page === 'login') {
  var login = addForm('/login')

  add(login, 'input', { type: 'email', name: 'email' })
  add(login, 'input', { type: 'password', name: 'password' })
  add(login, 'button', { type: 'submit' }, 'Sign in')
}

if (data.page === 'consent') {
  add(addForm('/consent'), 'button', { type: 'submit', name: 'decision', value: 'approve' }, 'Allow')
}

if (data.page === 'notice') {
  add(root, 'h1', {}, data.title)
}

if (data.page === 'forward') {
  window.location.replace(data.location)
}
