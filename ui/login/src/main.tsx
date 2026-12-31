import { type ComponentType } from 'react'
import { createRoot } from 'react-dom/client'
import { ConfirmEmailPage } from 'login:pages/ConfirmEmailPage'
import { ConsentPage } from 'login:pages/ConsentPage'
import { CreateAccountPage } from 'login:pages/CreateAccountPage'
import { DeviceConfirmPage } from 'login:pages/DeviceConfirmPage'
import { DeviceDecidedPage } from 'login:pages/DeviceDecidedPage'
import { DevicePage } from 'login:pages/DevicePage'
import { FactorAppPage } from 'login:pages/FactorAppPage'
import { FactorPage } from 'login:pages/FactorPage'
import { ForgotPasswordPage } from 'login:pages/ForgotPasswordPage'
import { ForwardPage } from 'login:pages/ForwardPage'
import { LoginPage } from 'login:pages/LoginPage'
import { NoAccessPage } from 'login:pages/NoAccessPage'
import { NoticePage } from 'login:pages/NoticePage'
import { RecoveryCodesPage } from 'login:pages/RecoveryCodesPage'
import { SetPasswordPage } from 'login:pages/SetPasswordPage'
import { SignUpPage } from 'login:pages/SignUpPage'
import { SignedInPage } from 'login:pages/SignedInPage'
import { SignOutPage } from 'login:pages/SignOutPage'
import { TotpPage } from 'login:pages/TotpPage'
import '@studiolambda/design/styles.css'

/**
 * Every page, by the name that the server knows it by.
 */
const pages = {
  'confirm-email': ConfirmEmailPage,
  'consent': ConsentPage,
  'create-account': CreateAccountPage,
  'device': DevicePage,
  'device-confirm': DeviceConfirmPage,
  'device-decided': DeviceDecidedPage,
  'factor': FactorPage,
  'factor-app': FactorAppPage,
  'forgot-password': ForgotPasswordPage,
  'forward': ForwardPage,
  'login': LoginPage,
  'no-access': NoAccessPage,
  'notice': NoticePage,
  'recovery-codes': RecoveryCodesPage,
  'set-password': SetPasswordPage,
  'sign-out': SignOutPage,
  'sign-up': SignUpPage,
  'signed-in': SignedInPage,
  'totp': TotpPage,
}

// The server writes the name of the page and its data into the document.
const { page, ...data } = JSON.parse(document.getElementById('page')!.textContent)
const Page = pages[page as keyof typeof pages] as ComponentType

createRoot(document.getElementById('root')!).render(<Page {...data} />)
