import { consoleApi } from '../api/console';
import { objects, str } from '../api/json';
import { Status } from '../components/Fields';
import { SafeText } from '../components/SafeText';
import { ErrorState, Loading, useLoad } from '../components/States';

export function Coverage() {
  const [loaded, reload] = useLoad(() => consoleApi.coverage(), 'coverage');
  if (loaded.state === 'loading') return <Loading what="coverage status" />;
  if (loaded.state === 'error') return <ErrorState error={loaded.error} onRetry={reload} />;
  return (
    <div>
      <h1>Coverage status</h1>
      <p className="note">
        What FuzeGate enforces today. Anything not listed as implemented is unsupported and
        denied, never “protected”. Source: <SafeText text={str(loaded.data, 'source')} />.
      </p>
      <table className="list">
        <caption className="visually-hidden">Surfaces</caption>
        <thead>
          <tr>
            <th scope="col">Surface</th>
            <th scope="col">Status</th>
            <th scope="col">Basis</th>
          </tr>
        </thead>
        <tbody>
          {objects(loaded.data, 'surfaces').map((s) => (
            <tr key={str(s, 'surface')}>
              <td>
                <SafeText text={str(s, 'surface')} />
              </td>
              <td>
                <Status value={str(s, 'status')} />
              </td>
              <td>
                <SafeText text={str(s, 'basis')} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
