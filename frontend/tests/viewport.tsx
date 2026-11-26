import { createRoot } from 'react-dom/client';
import { ViewportFixture } from './viewportApp';
import '../src/index.css';

createRoot(document.getElementById('root')!).render(<ViewportFixture />);
