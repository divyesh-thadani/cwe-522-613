const users = [
  { id: 1, username: 'alice', password: 'alice123', role: 'user', balance: 1200, notes: 'Flag-1 lives near account #2' },
  { id: 2, username: 'bob', password: 'bob123', role: 'user', balance: 9800, notes: 'FLAG-1{idor_basic_bac}' },
  { id: 3, username: 'admin', password: 'admin123', role: 'admin', balance: 999999, notes: 'FLAG-3{admin_takeover_via_weak_jwt}' }
];

const transfers = [
  { id: 101, ownerId: 1, to: 'electric-company', amount: 120, status: 'completed' },
  { id: 102, ownerId: 2, to: 'gym', amount: 70, status: 'completed' },
  { id: 103, ownerId: 3, to: 'internal-audit', amount: 1000, status: 'pending' }
];

module.exports = {
  users,
  transfers
};
