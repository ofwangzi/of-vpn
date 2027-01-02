import { IS_MOCK } from '../backend';

/** Mock previews use the desktop surround by default. For layout checks and screenshots
 *  frame=client uses the browser viewport as the window, including the native caption targets. */
export const APP_MODE = !IS_MOCK || new URLSearchParams(location.search).get('frame') === 'client';
