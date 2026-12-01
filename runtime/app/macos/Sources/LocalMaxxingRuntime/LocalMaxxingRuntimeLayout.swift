import CoreFoundation
import Foundation

/// Fixed read-only DOM observations. This does not grade visual design quality.
enum LocalMaxxingRuntimeLayout {
    static func validExpected(_ raw: Any?) -> Bool {
        guard let value = raw as? [String: Any], Set(value.keys) == [
            "viewport", "critical_selectors", "horizontal_overflow", "unlabeled_controls",
            "overlapping_controls", "missing_critical_controls"
        ], let viewport = value["viewport"] as? [String: Any], Set(viewport.keys) == ["width", "height"],
           let selectors = value["critical_selectors"] as? [String], 1...16 ~= selectors.count,
           Set(selectors).count == selectors.count,
           let overflow = value["horizontal_overflow"] as? NSNumber,
           CFGetTypeID(overflow) == CFBooleanGetTypeID(), !overflow.boolValue else { return false }
        for dimension in ["width", "height"] {
            guard let number = viewport[dimension] as? NSNumber,
                  CFGetTypeID(number) != CFBooleanGetTypeID(),
                  number.doubleValue == Double(number.intValue), 320...4096 ~= number.intValue else { return false }
        }
        for field in ["unlabeled_controls", "overlapping_controls", "missing_critical_controls"] {
            guard let list = value[field] as? [Any], list.isEmpty else { return false }
        }
        return selectors.allSatisfy { selector in
            guard selector.count <= 128, let range = selector.range(
                of: #"^(?:#[A-Za-z][A-Za-z0-9_.:-]*|\[data-omx(?:-[a-z0-9-]+)?="[A-Za-z0-9_.:-]+"\])$"#,
                options: .regularExpression
            ) else { return false }
            return range == selector.startIndex..<selector.endIndex
        }
    }

    static let script = #"""
        await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
        const expected = stepArguments.expected;
        const query = selector => Document.prototype.querySelector.call(document, selector);
        const controlsSelector = 'input:not([type="hidden"]),select,textarea,button,a[href],summary,[role="button"],[role="textbox"],[role="checkbox"],[role="combobox"],[role="switch"],[contenteditable="true"]';
        const shown = element => {
          if (!element || !element.isConnected) return false;
          let current = element;
          while (current) {
            const style = getComputedStyle(current);
            if (current.hidden || style.display === 'none' || style.visibility === 'hidden'
                || style.visibility === 'collapse' || style.contentVisibility === 'hidden'
                || Number(style.opacity || '1') <= 0) return false;
            current = current.parentElement;
          }
          const rect = element.getBoundingClientRect();
          return rect.width > 0 && rect.height > 0;
        };
        const label = element => {
          const aria = (element.getAttribute('aria-label') || '').trim();
          if (aria) return aria;
          const ids = (element.getAttribute('aria-labelledby') || '').trim().split(/\s+/).filter(Boolean);
          if (ids.length) {
            const labels = ids.map(id => Document.prototype.getElementById.call(document, id));
            if (labels.every(Boolean)) {
              const text = labels.map(node => node.textContent || '').join(' ').trim();
              if (text) return text;
            }
          }
          const associated = Array.from(element.labels || []).map(node => node.textContent || '').join(' ').trim();
          if (associated) return associated;
          const tag = element.tagName.toLowerCase();
          if (['button', 'a', 'summary'].includes(tag) || element.getAttribute('role') === 'button') return (element.textContent || '').trim();
          if (tag === 'input' && ['button', 'submit', 'reset'].includes(element.type)) return String(element.value || '').trim();
          return '';
        };
        const elements = Array.from(Document.prototype.querySelectorAll.call(document, controlsSelector));
        const actual = {viewport:{width:innerWidth,height:innerHeight}, critical_selectors:expected.critical_selectors,
          horizontal_overflow:Math.max(document.documentElement.scrollWidth, document.body?.scrollWidth || 0) > innerWidth + 1,
          unlabeled_controls:[], overlapping_controls:[], missing_critical_controls:[]};
        if (elements.length > 256) actual.unlabeled_controls.push('layout_control_limit_exceeded');
        elements.slice(0, 256).forEach((element, index) => {
          if (shown(element) && !label(element)) actual.unlabeled_controls.push(element.id ? '#' + element.id : 'control-' + index);
        });
        const critical = expected.critical_selectors.map(selector => {
          const element = query(selector);
          if (!shown(element) || !Element.prototype.matches.call(element, controlsSelector)) {
            actual.missing_critical_controls.push(selector); return null;
          }
          return element.getBoundingClientRect();
        });
        for (let left = 0; left < critical.length; left++) {
          for (let right = left + 1; right < critical.length; right++) {
            const a = critical[left], b = critical[right];
            if (a && b && Math.min(a.right,b.right) - Math.max(a.left,b.left) > 1
                && Math.min(a.bottom,b.bottom) - Math.max(a.top,b.top) > 1) {
              actual.overlapping_controls.push([expected.critical_selectors[left],expected.critical_selectors[right]]);
            }
          }
        }
        return {ok:true,actual};
        """#
}
