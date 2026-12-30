import { type ReactNode } from 'react'
import { domAnimation, LazyMotion, MotionConfig } from 'motion/react'
import * as m from 'motion/react-m'
import { Alert, Box, Container, Section, Stack } from '@studiolambda/design'

const MotionBox = m.create(Box)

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
 * Renders a page: a box in the middle of the window, which pops into place. A
 * form that comes back with an error is already there, so it does not move.
 */
export function Page({ media, title, description, error = null, children }: PageProps) {
  return (
    <LazyMotion features={domAnimation} strict>
      <MotionConfig reducedMotion="user">
        <title>{title}</title>
        <Container as="main" size="reading" placement="center">
          <Stack align="center">
            <MotionBox
              surface="card"
              size="medium"
              padding={{ base: 'large', medium: 'huge' }}
              initial={error === null && { opacity: 0, y: -32 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ type: 'spring', duration: 0.6, bounce: 0.3 }}>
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
            </MotionBox>
          </Stack>
        </Container>
      </MotionConfig>
    </LazyMotion>
  )
}
