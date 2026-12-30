import { Section, Skeleton, Stack, Text } from '@studiolambda/design'

/**
 * Renders the shape of a page while its data loads.
 */
export function PageSkeleton() {
  return (
    <Section level={1} titleSize="heading" title={<Skeleton />} gap="huge" aria-busy>
      <Stack gap="large">
        {[1, 2, 3, 4].map((line) => (
          <Text key={line}>
            <Skeleton />
          </Text>
        ))}
      </Stack>
    </Section>
  )
}
