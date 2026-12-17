const ID = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;

type Area = 'approvals' | 'actions' | 'tasks' | 'task-changes';

/**
 * The only link built from data: an in-console fragment to one object, from a validated
 * identifier. Anything else is rendered as plain text. The console never links to another origin.
 */
export function RouteLink({
  area,
  id,
  suffix,
  children,
}: {
  area: Area;
  id: string;
  suffix?: 'review';
  children: React.ReactNode;
}) {
  if (!ID.test(id)) {
    return <span>{children}</span>;
  }
  const href = `#/${area}/${id}${suffix === undefined ? '' : `/${suffix}`}`;
  // eslint-disable-next-line no-restricted-syntax -- an internal fragment from a validated id
  return <a href={href}>{children}</a>;
}
