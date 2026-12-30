import { Box, Section, type SectionProps } from '@studiolambda/design'

/**
 * Props for the Panel component.
 */
interface PanelProps extends Pick<SectionProps, 'title' | 'description' | 'actions' | 'children'> {}

/**
 * Renders a card with a title, for one part of a ProfileLayout.
 */
export function Panel(props: PanelProps) {
  return (
    <Box surface="card">
      <Section titleSize="body" {...props} />
    </Box>
  )
}
