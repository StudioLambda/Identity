// Signs in with a passkey: the one script of the login pages.
//
// The page works without it. The form it drives stays hidden until this file has seen that
// the browser can do the work. Whatever the server has to say comes as a page, because the
// form is posted like any other, so there are no words here.

const form = document.getElementById('passkey')
const button = form.querySelector('button')
const isSupported = typeof globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON === 'function'

/**
 * Asks the server for a challenge and the browser for a passkey that answers it, and puts
 * both into the form. When the server gives no challenge the form stays empty, and posting
 * it shows why.
 */
async function answer() {
  const response = await fetch('/login/passkey/options', {
    method: 'POST',
    body: new URLSearchParams({ csrf: form.elements.csrf.value }),
  })

  if (!response.ok) {
    return
  }

  const { id, options } = await response.json()
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options)
  const credential = await navigator.credentials.get({ publicKey })

  form.elements.ceremony.value = id
  form.elements.credential.value = JSON.stringify(credential)
}

form.addEventListener('submit', async function (event) {
  event.preventDefault()
  button.disabled = true

  try {
    await answer()
    form.submit()
  } catch {
    // The person closed the prompt, or has no passkey here. The page is still as it was.
    button.disabled = false
  }
})

form.hidden = !isSupported

// A page that comes back from the history has the button as it was left.
addEventListener('pageshow', function () {
  button.disabled = false
})
