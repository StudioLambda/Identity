import { type ReactNode } from 'react'
import { Box, DescriptionList, Grid, GridItem, Section, Stack } from '@studiolambda/design'

/**
 * Props for the ProfileLayout component.
 */
interface ProfileLayoutProps {
  /**
   * The picture of a person, or an icon.
   */
  readonly media: ReactNode
  readonly title: string
  readonly description?: string

  /**
   * What is worth seeing first, such as a state, as a Badge each.
   */
  readonly badges?: ReactNode

  /**
   * What there is to know, as a DescriptionItem each.
   */
  readonly facts: ReactNode

  /**
   * What can be done with it, as a Button each.
   */
  readonly actions?: ReactNode

  /**
   * What belongs to it, as a Panel each.
   */
  readonly children: ReactNode
}

/**
 * Renders the page of one person or thing: who it is on a card that stays in
 * view, and what belongs to it beside that card. Below it in a narrow window.
 */
export function ProfileLayout(props: ProfileLayoutProps) {
  const { media, title, description, badges, facts, actions, children } = props

  return (
    <Grid columns={{ base: 1, wide: '1:2' }} gap={{ base: 'medium', wide: 'large' }}>
      <GridItem sticky>
        <Box surface="card">
          <Section
            level={1}
            titleSize="subhead"
            align="center"
            media={media}
            title={title}
            description={description}>
            {badges !== undefined && (
              <Stack direction="row" gap="small" justify="center">
                {badges}
              </Stack>
            )}
            <DescriptionList>{facts}</DescriptionList>
            {actions !== undefined && <Stack gap="small">{actions}</Stack>}
          </Section>
        </Box>
      </GridItem>
      <Stack gap={{ base: 'medium', wide: 'large' }}>{children}</Stack>
    </Grid>
  )
}
