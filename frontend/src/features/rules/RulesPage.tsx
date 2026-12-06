import { RotateCw } from 'lucide-react'

import { Badge } from '../../components/ui/Badge'
import { Button } from '../../components/ui/Button'
import { Card, CardBody, CardFooter, CardHeader } from '../../components/ui/Card'
import { PageHeader } from '../../components/PageHeader'
import { ROUTES } from '../../routes'
import { useAuth } from '../auth/useAuth'
import { ListState } from '../workflow/ListState'
import { useRules } from './queries'
import { RuleDrawer } from './RuleDrawer'
import { RulesTable } from './RulesTable'
import { useRuleSelection } from './useRuleSelection'

export default function RulesPage() {
  const { isAdmin } = useAuth()
  const query = useRules()
  const selection = useRuleSelection()
  const selected = query.data?.items.find((r) => r.key === selection.key) ?? null

  return (
    <>
      <PageHeader
        title={ROUTES.rules.title}
        description={
          isAdmin
            ? 'The detection rules, their severity and ATT&CK mapping. Turn a rule on or off and tune its settings; every change is recorded in the audit log.'
            : 'The detection rules, their severity, settings and ATT&CK mapping. Administrators change them; you can read everything here.'
        }
      />
      <Card>
        <CardHeader
          title="Detection rules"
          description="Select a rule to see its settings and the limits each one accepts."
          actions={
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                void query.refetch()
              }}
              loading={query.isFetching && !query.isPending}
              leadingIcon={<RotateCw className="size-4" aria-hidden="true" />}
            >
              Refresh
            </Button>
          }
        />
        <CardBody>
          <ListState
            query={query}
            label="rules"
            isEmpty={(d) => d.items.length === 0}
            empty={{
              title: 'No rules',
              message: 'The server reported no detection rules.',
            }}
          >
            {(data) => <RulesTable items={data.items} onOpen={selection.open} />}
          </ListState>
        </CardBody>
        <CardFooter>
          <Badge>Live data</Badge>
          <span>From the rules API. Alerts raised earlier keep the settings they fired under.</span>
        </CardFooter>
      </Card>
      {selected !== null ? <RuleDrawer rule={selected} onClose={selection.close} /> : null}
    </>
  )
}
