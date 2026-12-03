import NotificationStack, { type StackNotification } from "@/components/vendor/notification-stack/notification-stack";

export function Notifications({ items, onDismiss }: { items: StackNotification[]; onDismiss: (id: string) => void }) {
  if (!items.length) {
    return null;
  }
  // The stack takes its list once and tracks dismissals itself, so a changed list remounts it.
  return (
    <div className="fixed right-6 bottom-5 z-10 w-[340px]">
      <NotificationStack key={items.map((item) => item.id).join(" ")} notifications={items} onDismiss={onDismiss} />
    </div>
  );
}
