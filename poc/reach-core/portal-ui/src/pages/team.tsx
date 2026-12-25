import { Card } from "@datarelay-labs/foundation";
import type { Block, Model } from "../model";
import { ActionMenu, ItemList, ListRow, PageSection } from "../ui";
import { Form } from "../ui/forms";

function Row({ block: b }: { block: Block }) {
  const forms = b.forms ?? [];
  // What takes something away waits behind the menu, with its confirmation.
  const calm = forms.filter(form => !form.confirm), taking = forms.filter(form => form.confirm);
  return (
    <ListRow
      title={b.title}
      meta={b.lines.map((line, i) => <div key={i}>{line}</div>)}
      action={<>
        {calm.map(form => <Form key={form.submit.label} form={form} variant="secondary" />)}
        {taking.length > 0 && (
          <ActionMenu label={b.title}>
            {taking.map(form => <Form key={form.submit.label} form={form} variant="danger" />)}
          </ActionMenu>
        )}
      </>}
    />
  );
}

export function Team({ cards }: { cards: Extract<Model, { page: "team" }>["cards"] }) {
  return (
    <>
      {cards.filter(card => card.sections.length > 0).map(card => (
        <PageSection key={card.title} title={card.title}>
          <Card>
            <ItemList>{card.sections.map((block, i) => <Row key={i} block={block} />)}</ItemList>
          </Card>
        </PageSection>
      ))}
    </>
  );
}
