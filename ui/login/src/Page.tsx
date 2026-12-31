import { type ReactNode } from 'react'
import { Alert, Box, Container, Section, Stack } from '@studiolambda/design'
import styles from './Page.module.css'

/**
 * Props for the Page component.
 */
interface PageProps {
  /**
   * What the page is about: a person, or an icon.
   */
  readonly media: ReactNode
  readonly title: string
  readonly description: string

  /**
   * What went wrong with the form, if anything.
   */
  readonly error?: string | null
  readonly children?: ReactNode
}

/**
 * Renders a page: the logo, when there is one, over a box in the middle of the window, which pops into place. A
 * form that comes back with an error is already there, so it does not move.
 */
export function Page({ media, title, description, error = null, children }: PageProps) {
  return (
    <>
      <title>{title}</title>
      <Container as="main" size="reading" placement="center">
        <Stack align="center" gap="large">
          <div className={styles.logo} />
          <Box
            surface="card"
            size="medium"
            padding={{ base: 'large', medium: 'huge' }}
            className={error === null ? styles.pop : undefined}>
            <Section
              level={1}
              titleSize="heading"
              align="center"
              gap="large"
              media={media}
              title={title}
              description={description}>
              {error !== null && (
                <Alert status="error" role="alert">
                  {error}
                </Alert>
              )}
              {children}
            </Section>
          </Box>
        </Stack>
      </Container>
    </>
  )
}
